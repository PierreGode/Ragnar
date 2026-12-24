#!/usr/bin/env python3
"""
Rubber Ducky Script Parser and HID Executor
Supports both official .ducky syntax and plain text instructions

WARNING: This module contains tools for hardware-level input emulation.
Only use on systems you own or have explicit permission to test.
"""

import base64
import csv
import difflib
import hashlib
import io
import os
import re
import json
import select
import shutil
import subprocess
import threading
import time
import random
import tempfile
import logging
from datetime import datetime, timezone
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
    'DOWN_ARROW': 'DOWN', 'UP_ARROW': 'UP',
    'LEFT_ARROW': 'LEFT', 'RIGHT_ARROW': 'RIGHT',
    'PAGE_UP': 'PAGEUP', 'PAGE_DOWN': 'PAGEDOWN',
    'CAPS_LOCK': 'CAPSLOCK', 'NUM_LOCK': 'NUMLOCK',
    'SCROLL_LOCK': 'SCROLLLOCK', 'PRINT_SCREEN': 'PRINTSCREEN',
    'DEL': 'DELETE',
    'MENU': 'APP', 'APPLICATION': 'APP', 'CONTEXTMENU': 'APP',
}

# Modifier key mappings
MODIFIERS = {
    'CTRL': 0x01,
    'SHIFT': 0x02,
    'ALT': 0x04,
    'GUI': 0x08,  # Windows/Command key
}

# Platform spellings of the four modifiers (docs: CONTROL/CTRL,
# COMMAND/WINDOWS/GUI, OPTION/ALT).
MODIFIER_ALIASES = {
    'CONTROL': 'CTRL',
    'COMMAND': 'GUI',
    'WINDOWS': 'GUI',
    'WIN': 'GUI',
    'OPTION': 'ALT',
    'OPT': 'ALT',
}


def _canonical_modifier(token: str) -> str:
    upper = token.upper()
    return MODIFIER_ALIASES.get(upper, upper)


# Mouse button bitmask (USB HID boot mouse, first report byte).
MOUSE_BUTTONS = {
    'LEFT': 0x01,
    'RIGHT': 0x02,
    'MIDDLE': 0x04,
}

# HOLD / RELEASE accept these explicit names for mouse buttons. Bare LEFT and
# RIGHT stay keyboard arrow keys there: those are DuckyScript 3.0 key names and
# must not change meaning just because a mouse gadget exists. MOUSE_CLICK and
# MOUSE_PRESS still accept bare button names (LEFT/RIGHT/MIDDLE) because the
# command itself says it is mouse input.
MOUSE_BUTTON_ALIASES = {
    'MOUSE_LEFT': 'LEFT', 'LMB': 'LEFT', 'LEFT_BUTTON': 'LEFT',
    'MOUSE_RIGHT': 'RIGHT', 'RMB': 'RIGHT', 'RIGHT_BUTTON': 'RIGHT',
    'MOUSE_MIDDLE': 'MIDDLE', 'MMB': 'MIDDLE', 'MIDDLE_BUTTON': 'MIDDLE',
}


def _canonical_mouse_button(token: str) -> str:
    upper = (token or '').strip().upper()
    return MOUSE_BUTTON_ALIASES.get(upper, upper)

# A single mouse command may not emit unbounded streams of reports; larger
# moves/scrolls belong in a loop where the payload can track progress.
MOUSE_MAX_DELTA = 100_000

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
            r'(?<![A-Za-z0-9_$-])' + re.escape(name) + r'(?![A-Za-z0-9_-])')
        line = pattern.sub(lambda _m, v=defines[name]: v, line)
    return line


# ---------------------------------------------------------------------------
# DuckyScript 3.0 expressions
#
# Conditions, loop counters, assignments and RETURN values are expressions over
# uint16-style integers, quoted strings, variables (``$NAME``) and function
# calls. The grammar is the one documented by Hak5: parentheses, ``^`` for
# exponentiation, ``* / %``, ``+ -``, shifts, bitwise ``& |``, comparisons,
# ``&&`` and ``||``. Unary ``- ! ~`` bind tighter than every binary operator.
# ---------------------------------------------------------------------------

_BINARY_PRECEDENCE = {
    '||': 1, '&&': 2,
    '|': 3, '&': 4,
    '==': 5, '!=': 5,
    '<': 6, '>': 6, '<=': 6, '>=': 6,
    '<<': 7, '>>': 7,
    '+': 8, '-': 8,
    '*': 9, '/': 9, '%': 9,
    '^': 10,
}
_RIGHT_ASSOC = frozenset({'^'})

_TOKEN_RE = re.compile(
    r'(?P<number>0[xX][0-9A-Fa-f]+|\d+)'
    r'|(?P<string>"(?:\\.|[^"\\])*")'
    r'|(?P<var>\$[A-Za-z_][A-Za-z0-9_]*)'
    r'|(?P<const>#[A-Za-z0-9_-]+)'
    r'|(?P<op>\|\||&&|==|!=|>=|<=|<<|>>|[()+\-*/%^<>&|!~,])'
    r'|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)'
)

_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', '"': '"', '\\': '\\', '0': '\0'}

_MISSING = object()


class DuckyError(Exception):
    """A parse-time or run-time DuckyScript error."""


class _ReturnSignal(Exception):
    """Raised by ``RETURN`` to unwind to the calling function."""

    def __init__(self, value=None):
        super().__init__()
        self.value = value


class _StopSignal(Exception):
    """Raised by ``STOP_PAYLOAD``."""


class _RestartSignal(Exception):
    """Raised by ``RESTART_PAYLOAD``."""


class _TimeoutSignal(Exception):
    """Raised when the executor exceeds its wall-clock budget."""


def _unescape(text: str) -> str:
    out = []
    i = 0
    while i < len(text):
        char = text[i]
        if char == '\\' and i + 1 < len(text):
            out.append(_ESCAPES.get(text[i + 1], text[i + 1]))
            i += 2
        else:
            out.append(char)
            i += 1
    return ''.join(out)


def _tokenize_expr(text: str):
    tokens = []
    pos = 0
    length = len(text)
    while pos < length:
        if text[pos].isspace():
            pos += 1
            continue
        match = _TOKEN_RE.match(text, pos)
        if not match:
            raise DuckyError(f"Unexpected character {text[pos]!r} in expression")
        kind = match.lastgroup
        raw = match.group(kind)
        if kind == 'number':
            tokens.append(('num', int(raw, 16) if raw[:2].lower() == '0x' else int(raw)))
        elif kind == 'string':
            tokens.append(('str', _unescape(raw[1:-1])))
        elif kind == 'var':
            tokens.append(('var', '$' + raw[1:].upper()))
        elif kind == 'const':
            raise DuckyError(f"Undefined constant '{raw}'")
        elif kind == 'ident':
            tokens.append(('ident', raw.upper()))
        else:
            tokens.append(('op', raw))
        pos = match.end()
    return tokens


class _ExprParser:
    """Recursive-descent parser for DuckyScript 3.0 expressions."""

    def __init__(self, tokens, source):
        self.tokens = tokens
        self.source = source
        self.pos = 0

    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def _take(self):
        token = self._peek()
        self.pos += 1
        return token

    def parse(self):
        node = self._expression(0)
        if self.pos != len(self.tokens):
            kind, value = self._peek()
            raise DuckyError(f"Unexpected {value!r} in expression {self.source!r}")
        return node

    def _expression(self, min_precedence):
        left = self._unary()
        while True:
            kind, value = self._peek()
            if kind != 'op' or value not in _BINARY_PRECEDENCE:
                break
            precedence = _BINARY_PRECEDENCE[value]
            if precedence < min_precedence:
                break
            self._take()
            next_min = precedence if value in _RIGHT_ASSOC else precedence + 1
            right = self._expression(next_min)
            left = ('bin', value, left, right)
        return left

    def _unary(self):
        kind, value = self._peek()
        if kind == 'op' and value in ('-', '+', '!', '~'):
            self._take()
            return ('un', value, self._unary())
        return self._primary()

    def _primary(self):
        kind, value = self._take()
        if kind is None:
            raise DuckyError(f"Unexpected end of expression {self.source!r}")
        if kind in ('num', 'str', 'var'):
            return (kind, value)
        if kind == 'ident':
            if value in ('TRUE', 'FALSE'):
                return ('num', 1 if value == 'TRUE' else 0)
            if value in _NAMED_CONSTANTS:
                return ('num', _NAMED_CONSTANTS[value])
            if self._peek() == ('op', '('):
                self._take()
                args = []
                if self._peek() != ('op', ')'):
                    while True:
                        args.append(self._expression(0))
                        if self._peek() == ('op', ','):
                            self._take()
                            continue
                        break
                if self._take() != ('op', ')'):
                    raise DuckyError(f"Expected ')' in expression {self.source!r}")
                return ('call', value, args)
            raise DuckyError(f"Unknown identifier '{value}' in expression")
        if kind == 'op' and value == '(':
            node = self._expression(0)
            if self._take() != ('op', ')'):
                raise DuckyError(f"Expected ')' in expression {self.source!r}")
            return node
        raise DuckyError(f"Unexpected {value!r} in expression {self.source!r}")


def _parse_expression(source: str):
    tokens = _tokenize_expr(source)
    if not tokens:
        raise DuckyError("Expected an expression")
    return _ExprParser(tokens, source).parse()


def _as_int(value) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return 0
    return 0


def _truthy(value) -> bool:
    if isinstance(value, str):
        return value not in ('', '0') and value.upper() != 'FALSE'
    return bool(_as_int(value))


def _split_head(line: str):
    """Split a statement line into ``(HEAD, rest_or_None)``."""
    parts = line.strip().split(None, 1)
    if not parts:
        return '', None
    return parts[0].upper(), (parts[1] if len(parts) > 1 else None)


def _common_indent(lines: List[str]) -> int:
    """Minimum leading-whitespace width over the non-blank lines of a block."""
    indents = [len(line) - len(line.lstrip()) for line in lines if line.strip()]
    return min(indents) if indents else 0


def _strip_then(text: Optional[str]) -> str:
    stripped = (text or '').rstrip()
    match = re.search(r'(?<![A-Za-z0-9_$])THEN$', stripped, flags=re.IGNORECASE)
    return (stripped[:match.start()] if match else stripped).strip()


def _split_args(text: str) -> List[str]:
    """Split a call's argument list on top-level commas, respecting quotes."""
    args: List[str] = []
    buf: List[str] = []
    depth = 0
    quoted = False
    i = 0
    while i < len(text):
        char = text[i]
        if quoted:
            buf.append(char)
            if char == '\\' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                quoted = False
        elif char == '"':
            quoted = True
            buf.append(char)
        elif char == '(':
            depth += 1
            buf.append(char)
        elif char == ')':
            depth -= 1
            buf.append(char)
        elif char == ',' and depth == 0:
            args.append(''.join(buf).strip())
            buf = []
        else:
            buf.append(char)
        i += 1
    if buf or args:
        args.append(''.join(buf).strip())
    return [a for a in args if a]


def _preview_value(value) -> str:
    """Render a literal expression node for the preview pane."""
    if isinstance(value, tuple) and len(value) == 2:
        if value[0] == 'num':
            return str(value[1])
        if value[0] == 'str':
            return repr(value[1])
    if isinstance(value, tuple):
        return '<expression>'
    return str(value)


def _split_mouse_args(text: Optional[str]) -> List[str]:
    """Split mouse-command arguments: comma-separated or whitespace-separated.

    Whitespace splitting only happens at the top level, so parenthesised
    expressions such as ``($X + 1) -2`` stay a single argument.
    """
    text = (text or '').strip()
    if not text:
        return []
    if ',' in text:
        return _split_args(text)
    args: List[str] = []
    buf: List[str] = []
    quote = None
    depth = 0
    i = 0
    while i < len(text):
        char = text[i]
        if quote:
            buf.append(char)
            if char == '\\' and i + 1 < len(text):
                i += 1
                buf.append(text[i])
            elif char == quote:
                quote = None
        elif char in ('"', "'"):
            quote = char
            buf.append(char)
        elif char == '(':
            depth += 1
            buf.append(char)
        elif char == ')':
            depth = max(0, depth - 1)
            buf.append(char)
        elif char.isspace() and depth == 0:
            if buf:
                args.append(''.join(buf))
                buf = []
        else:
            buf.append(char)
        i += 1
    if buf:
        args.append(''.join(buf))
    return args


_CALL_RE = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*$')

_OP_TYPES = frozenset({
    'string', 'key', 'key_with_modifier', 'delay', 'hold', 'release',
    'random_char', 'mouse_move', 'mouse_click', 'mouse_scroll', 'mouse_button',
    'wait_lock', 'save_lock', 'restore_lock',
})

# Names that appear bare (no ``$`` or ``#``) inside DuckyScript expressions.
_NAMED_CONSTANTS = {
    # OS names compared against $_OS (the OS_DETECT extension). $_OS reports
    # 0 here, so none of these match unless a payload sets $_OS itself.
    'WINDOWS': 1, 'MACOS': 2, 'LINUX': 3, 'CHROMEOS': 4,
    'ANDROID': 5, 'IOS': 6,
    # OS_DETECT enumeration counters start at zero.
    'WINDOWS_HOST_REQUEST_COUNT': 0, 'MACOS_HOST_REQUEST_COUNT': 0,
    'LINUX_HOST_REQUEST_COUNT': 0,
}

# String-block variants: (adds ENTER after each line). All end at either
# END_STRING or END_STRINGLN; payloads in the wild use both.
_STRING_BLOCK_HEADS = {
    'STRING_BLOCK': False,
    'STRINGLN_BLOCK': True,
    'STRING_BASH': False,
    'STRINGLN_BASH': True,
    'STRING_POWERSHELL': False,
    'STRINGLN_POWERSHELL': True,
    'STRING_PYTHON': False,
    'STRINGLN_PYTHON': True,
}

_RANDOM_COMMANDS = {
    'RANDOM_LOWERCASE_LETTER': 'abcdefghijklmnopqrstuvwxyz',
    'RANDOM_UPPERCASE_LETTER': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    'RANDOM_LETTER': 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ',
    'RANDOM_NUMBER': '0123456789',
    'RANDOM_SPECIAL': '!@#$%^&*()',
    'RANDOM_CHAR': ('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
                    '0123456789!@#$%^&*()'),
}

# Conditional-compilation blocks keyed by whether the named DEFINE is truthy.
# The IF_NOT_* spellings are PayloadStudio's negated aliases.
_IF_DEFINED_HEADS = {
    'IF_DEFINED_TRUE': True,
    'IF_DEFINED_FALSE': False,
    'IF_NOT_DEFINED_TRUE': False,
    'IF_NOT_DEFINED_FALSE': True,
}

# Commands that need hardware this gadget does not expose. They fail loudly
# rather than silently dropping a payload that would otherwise half-run.
_UNSUPPORTED_HARDWARE = frozenset({
    'WAIT_FOR_BUTTON_PRESS',
    'EXFIL', 'SAVE_ATTACKMODE', 'RESTORE_ATTACKMODE',
    'HIDE_PAYLOAD', 'RESTORE_PAYLOAD', 'RESET',
})

# Host lock-key feedback waits. The boot-keyboard report descriptor exposes a
# 1-byte LED output report (NumLock/CapsLock/ScrollLock bits), readable from
# /dev/hidg0, so the executor can wait for the host's reported lock state.
_WAIT_FOR_LOCK_COMMANDS = {
    'WAIT_FOR_CAPS_ON': ('caps', 'on'),
    'WAIT_FOR_CAPS_OFF': ('caps', 'off'),
    'WAIT_FOR_CAPS_CHANGE': ('caps', 'change'),
    'WAIT_FOR_NUM_ON': ('num', 'on'),
    'WAIT_FOR_NUM_OFF': ('num', 'off'),
    'WAIT_FOR_NUM_CHANGE': ('num', 'change'),
    'WAIT_FOR_SCROLL_ON': ('scroll', 'on'),
    'WAIT_FOR_SCROLL_OFF': ('scroll', 'off'),
    'WAIT_FOR_SCROLL_CHANGE': ('scroll', 'change'),
}


class RubberDuckyScript:
    """Parser and executor for Rubber Ducky scripts"""
    def __init__(self):
        self.commands = []
        self.errors = []
        self.warnings = []
        # DuckyScript's DEFAULT_DELAY: milliseconds inserted between commands
        # when a payload does not specify its own DELAY after each step.
        self.default_delay = None
        # Parsed statement tree; ``None`` until a parser runs. Flat scripts
        # still get one (built from ``commands``) so execution has a single path.
        self._program = None
        self._defines = {}
        self._functions = {}
        self._vars = {}
        self._rand_min = 0
        self._rand_max = 9
        self._held_mods = 0
        self._held_keys: List[str] = []
        self._held_mouse = 0
        self._mouse_fh = None
        self._keyboard_path = ''
        self._fh = None
        self._lock_state: Optional[int] = None
        self._saved_lock_state: Optional[int] = None
        self._received_led_reply = False
        # Dry-run simulation (see :meth:`simulate`): delays are accumulated
        # instead of slept, and send methods are replaced with recorders.
        self._dry_run = False
        self._sim_seconds = 0.0
        self._sim_events: List[Dict] = []
        self._sim_chars = 0

    def parse_ducky_format(self, content: str) -> bool:
        """Parse official Rubber Ducky .ducky syntax (DuckyScript 1.0 and 3.0).

        Supports the 1.0 commands (DELAY, DEFAULT_DELAY, STRING, STRINGLN,
        STRING/STRINGLN blocks, key names, modifiers, REM/REM_BLOCK, DEFINE and
        ATTACKMODE) plus the 3.0 language: VAR, assignment and arithmetic,
        comparisons, logical and bitwise operators, IF / ELSE IF / ELSE /
        END_IF, WHILE / END_WHILE, FUNCTION / END_FUNCTION with parameters and
        RETURN, STOP_PAYLOAD, RESTART_PAYLOAD, REPEAT, IF_DEFINED_TRUE/FALSE
        blocks, HOLD/RELEASE, INJECT_MOD, the RANDOM_* keystroke commands,
        the WAIT_FOR_* lock-key waits, SAVE/RESTORE_HOST_KEYBOARD_LOCK_STATE,
        and the STRINGLN_BASH / *_POWERSHELL string blocks.

        Parsing builds an AST (``self._program``) that :meth:`execute_on_device`
        walks at run time, because branch bodies and loop counts depend on
        variable values. ``self.commands`` keeps a flat, source-order view of
        every keystroke the payload can emit, which is what the preview pane and
        the Hak5 compatibility check consume.
        """
        self.commands = []
        self.errors = []
        self.warnings = []
        self.default_delay = None
        self._functions = {}
        self._vars = {}
        lines = content.lstrip('\ufeff').splitlines()
        self._defines = self._collect_defines(lines)
        nodes, i, term, _rest = self._parse_block(lines, 0, ())
        if term:
            self.errors.append(f"Line {i}: Unexpected '{term}'")
        self._program = nodes
        self.commands = list(self._flatten(nodes))
        return not self.errors

    # -- statement parser ---------------------------------------------------

    def _parse_expr(self, source: Optional[str], line_num: int):
        try:
            return _parse_expression(source or '')
        except DuckyError as e:
            self.errors.append(f"Line {line_num}: {e}")
            return ('num', 0)

    def _define_flag(self, flag: str) -> bool:
        """Truthiness of a ``DEFINE`` constant for IF_DEFINED_TRUE/FALSE."""
        name = flag.strip()
        candidates = [name]
        if name.startswith('#'):
            candidates.append(name[1:])
        else:
            candidates.append('#' + name)
        for candidate in candidates:
            if candidate in self._defines:
                value = str(self._defines[candidate]).strip().strip('"')
                return value.upper() not in ('', '0', 'FALSE')
        return False

    def _parse_block(self, lines: List[str], i: int, terminators: Tuple[str, ...]):
        """Parse statements until one of ``terminators`` (or EOF).

        Returns ``(nodes, next_index, terminator_head, terminator_rest)``.
        ``terminator_head`` is ``''`` at end of input.
        """
        nodes: List[Dict] = []
        total = len(lines)
        while i < total:
            line = lines[i].strip()
            line_num = i + 1
            i += 1

            if not line or line.startswith('#'):
                continue

            raw_head, _raw_rest = _split_head(line)
            # IF_DEFINED_* names the constant to test; expanding it first would
            # replace the flag name with its value.
            if self._defines and raw_head not in _IF_DEFINED_HEADS:
                line = _substitute_defines(line, self._defines)

            head, rest = _split_head(line)
            if head in terminators:
                return nodes, i, head, rest

            if head in ('ELSE', 'END_IF', 'END_WHILE', 'END_FUNCTION',
                        'END_IF_DEFINED'):
                self.errors.append(f"Line {line_num}: Unexpected '{head}'")
                continue

            # Block constructs: consume up to the matching terminator line.
            if head in ('REM_BLOCK', 'REM_BLOCK_DOCUMENTATION'):
                i = _skip_until(lines, i, ('END_REM',))
                continue
            if head == 'EXTENSION':
                i = _skip_until(lines, i, ('END_EXTENSION',))
                continue
            if head in _STRING_BLOCK_HEADS or (head == 'STRINGLN' and rest is None):
                tail = True if head == 'STRINGLN' else _STRING_BLOCK_HEADS[head]
                terms = ('END_STRINGLN', 'END_STRING')
                block, i = _take_until(lines, i, terms)
                ended = i > 0 and _split_head(lines[i - 1])[0] in terms
                if head == 'STRINGLN' and not ended:
                    self.errors.append(f"Line {line_num}: STRINGLN requires text")
                    continue
                indent = _common_indent(block)
                for bline in block:
                    if self._defines:
                        bline = _substitute_defines(bline, self._defines)
                    if bline.strip():
                        nodes.append({'type': 'string',
                                      'text': bline[indent:].rstrip()})
                    if tail:
                        nodes.append({'type': 'key', 'key': 'ENTER'})
                continue
            if head in _IF_DEFINED_HEADS:
                flag = (rest or '').strip()
                if not flag:
                    self.errors.append(f"Line {line_num}: {head} requires #NAME")
                body, i, term, _trest = self._parse_block(
                    lines, i, ('END_IF_DEFINED',))
                if term != 'END_IF_DEFINED':
                    self.errors.append(
                        f"Line {line_num}: {head} without END_IF_DEFINED")
                if flag and self._define_flag(flag) == _IF_DEFINED_HEADS[head]:
                    nodes.extend(body)
                continue
            if head == 'BUTTON_DEF':
                i = _skip_until(lines, i, ('END_BUTTON',))
                self.errors.append(
                    f"Line {line_num}: BUTTON_DEF is not supported on Ragnar's HID gadget")
                continue

            if head == 'REM':
                continue
            if head == 'DEFINE':
                continue

            if head == 'REPEAT':
                repeat = re.match(r'^REPEAT\s+(\d+)\s*(.*)$', line,
                                  re.IGNORECASE)
                if not repeat:
                    self.errors.append(f"Line {line_num}: REPEAT requires a count")
                    continue
                count = min(int(repeat.group(1)), 100000)
                tail = repeat.group(2).strip()
                if tail:
                    # ``REPEAT 12 TAB`` repeats the command on the same line.
                    repeated, _ri, _rt, _rr = self._parse_block([tail], 0, ())
                elif nodes:
                    # Bare ``REPEAT n`` repeats whatever statement came before.
                    repeated = [dict(nodes[-1])]
                else:
                    repeated = []
                if not repeated:
                    self.errors.append(f"Line {line_num}: REPEAT has nothing to repeat")
                    continue
                for _ in range(count):
                    nodes.extend(dict(node) for node in repeated)
                continue

            if head == 'ATTACKMODE':
                self.warnings.append(
                    f"Line {line_num}: {head} has no effect on Ragnar's fixed USB gadget")
                continue
            if head in ('LED_OFF', 'LED_R', 'LED_G', 'DISABLE_BUTTON', 'ENABLE_BUTTON',
                        'WAIT_FOR_STORAGE_ACTIVITY'):
                self.warnings.append(
                    f"Line {line_num}: {head} ignored (no addressable LED/button)")
                continue
            if head in _WAIT_FOR_LOCK_COMMANDS:
                lock, mode = _WAIT_FOR_LOCK_COMMANDS[head]
                nodes.append({'type': 'wait_lock', 'lock': lock,
                              'mode': mode, 'line': line_num})
                continue
            if head in ('SAVE_HOST_KEYBOARD_LOCK_STATE',
                        'RESTORE_HOST_KEYBOARD_LOCK_STATE'):
                nodes.append({
                    'type': ('save_lock' if head.startswith('SAVE')
                             else 'restore_lock'),
                    'line': line_num,
                })
                continue
            if head in _UNSUPPORTED_HARDWARE:
                self.errors.append(
                    f"Line {line_num}: {head} is not supported on Ragnar's HID gadget")
                continue

            if head == 'VAR':
                match = re.match(
                    r'^VAR\s+(\$[A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*(.*))?$',
                    line, re.IGNORECASE)
                if not match:
                    self.errors.append(
                        f"Line {line_num}: VAR requires $NAME [= expression]")
                    continue
                name = '$' + match.group(1)[1:].upper()
                expr = (self._parse_expr(match.group(2), line_num)
                        if match.group(2) else ('num', 0))
                nodes.append({'type': 'var', 'name': name, 'expr': expr,
                              'line': line_num})
                continue

            match = re.match(r'^(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$', line)
            if match:
                nodes.append({
                    'type': 'assign',
                    'name': '$' + match.group(1)[1:].upper(),
                    'expr': self._parse_expr(match.group(2), line_num),
                    'line': line_num,
                })
                continue

            if head == 'IF':
                cond = self._parse_expr(_strip_then(rest), line_num)
                branches = []
                else_body = None
                body, i, term, trest = self._parse_block(lines, i, ('ELSE', 'END_IF'))
                branches.append((cond, body))
                while term == 'ELSE' and (trest or '').upper().startswith('IF'):
                    cond = self._parse_expr(_strip_then(trest[2:].strip()), line_num)
                    body, i, term, trest = self._parse_block(lines, i, ('ELSE', 'END_IF'))
                    branches.append((cond, body))
                if term == 'ELSE':
                    else_text = (trest or '').strip()
                    if else_text.upper().endswith('THEN'):
                        # ``ELSE (cond) THEN`` behaves as a final ELSE IF.
                        cond = self._parse_expr(_strip_then(else_text), line_num)
                        body, i, term, _trest = self._parse_block(
                            lines, i, ('END_IF',))
                        branches.append((cond, body))
                    else:
                        else_body, i, term, _trest = self._parse_block(
                            lines, i, ('END_IF',))
                if term != 'END_IF':
                    self.errors.append(f"Line {line_num}: IF without END_IF")
                nodes.append({'type': 'if', 'branches': branches,
                              'else': else_body, 'line': line_num})
                continue

            if head == 'WHILE':
                cond = self._parse_expr(rest, line_num)
                body, i, term, _trest = self._parse_block(
                    lines, i, ('END_WHILE',))
                if term != 'END_WHILE':
                    self.errors.append(f"Line {line_num}: WHILE without END_WHILE")
                nodes.append({'type': 'while', 'cond': cond, 'body': body,
                              'line': line_num})
                continue

            if head == 'FUNCTION':
                match = re.match(
                    r'^([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*$', rest or '')
                if not match:
                    self.errors.append(
                        f"Line {line_num}: FUNCTION requires NAME(params)")
                    continue
                name = match.group(1).upper()
                params = ['$' + p.strip().lstrip('$').upper()
                          for p in match.group(2).split(',') if p.strip()]
                body, i, term, _trest = self._parse_block(
                    lines, i, ('END_FUNCTION',))
                if term != 'END_FUNCTION':
                    self.errors.append(
                        f"Line {line_num}: FUNCTION without END_FUNCTION")
                function = {'name': name, 'params': params, 'body': body,
                            'line': line_num}
                self._functions[name] = function
                nodes.append({'type': 'function', **function})
                continue

            if head == 'RETURN':
                expr = self._parse_expr(rest, line_num) if rest else None
                nodes.append({'type': 'return', 'expr': expr, 'line': line_num})
                continue

            if head == 'STOP_PAYLOAD':
                nodes.append({'type': 'stop', 'line': line_num})
                continue
            if head == 'RESTART_PAYLOAD':
                nodes.append({'type': 'restart', 'line': line_num})
                continue

            if head in ('HOLD', 'RELEASE'):
                if not rest:
                    self.errors.append(f"Line {line_num}: {head} requires a key")
                    continue
                nodes.append({'type': head.lower(), 'key': rest.strip().upper(),
                              'line': line_num})
                continue

            if head == 'INJECT_MOD':
                token = (rest or '').strip()
                if not token:
                    # Bare INJECT_MOD is a declaration used before HOLD; it
                    # emits nothing itself.
                    self.warnings.append(
                        f"Line {line_num}: bare INJECT_MOD declaration ignored")
                    continue
                modifier = MODIFIERS.get(_canonical_modifier(token))
                if not modifier:
                    self.errors.append(
                        f"Line {line_num}: INJECT_MOD requires a modifier")
                    continue
                nodes.append({'type': 'key_with_modifier', 'key': None,
                              'modifiers': modifier})
                continue

            if head in _RANDOM_COMMANDS:
                nodes.append({'type': 'random_char',
                              'charset': _RANDOM_COMMANDS[head],
                              'label': head, 'line': line_num})
                continue

            if head == 'DELAY':
                if not rest:
                    self.errors.append(f"Line {line_num}: DELAY requires milliseconds")
                    continue
                argument = rest.strip()
                if argument.isdigit():
                    nodes.append({'type': 'delay', 'ms': int(argument)})
                else:
                    nodes.append({'type': 'delay', 'dynamic': True,
                                  'ms': self._parse_expr(argument, line_num)})
                continue

            if head in ('DEFAULT_DELAY', 'DEFAULTDELAY'):
                if not rest or not rest.strip().isdigit():
                    self.errors.append(
                        f"Line {line_num}: DEFAULT_DELAY requires milliseconds")
                    continue
                self.default_delay = int(rest.strip())
                continue

            if head in ('STRING', 'STRINGLN'):
                if rest is None:
                    self.errors.append(f"Line {line_num}: {head} requires text")
                    continue
                nodes.append({'type': 'string', 'text': rest})
                if head == 'STRINGLN':
                    nodes.append({'type': 'key', 'key': 'ENTER'})
                continue

            if head in ('ENTER', 'SPACE', 'TAB'):
                nodes.append({'type': 'key', 'key': head})
                continue

            if head in ('MOUSE_MOVE', 'MOUSEMOVE', 'MOVE'):
                args = _split_mouse_args(rest)
                if len(args) != 2:
                    self.errors.append(
                        f"Line {line_num}: {head} requires x and y")
                    continue
                nodes.append({'type': 'mouse_move',
                              'x': self._parse_expr(args[0], line_num),
                              'y': self._parse_expr(args[1], line_num),
                              'line': line_num})
                continue

            if head in ('MOUSE_SCROLL', 'MOUSEWHEEL', 'MOUSE_WHEEL',
                        'SCROLL', 'WHEEL'):
                args = _split_mouse_args(rest)
                if len(args) != 1:
                    self.errors.append(
                        f"Line {line_num}: {head} requires an amount")
                    continue
                nodes.append({'type': 'mouse_scroll',
                              'amount': self._parse_expr(args[0], line_num),
                              'line': line_num})
                continue

            if head in ('MOUSE_CLICK', 'CLICK', 'LEFTCLICK', 'RIGHTCLICK',
                        'MIDDLECLICK', 'LEFT_CLICK', 'RIGHT_CLICK',
                        'MIDDLE_CLICK'):
                default = {'LEFTCLICK': 'LEFT', 'RIGHTCLICK': 'RIGHT',
                           'MIDDLECLICK': 'MIDDLE',
                           'LEFT_CLICK': 'LEFT', 'RIGHT_CLICK': 'RIGHT',
                           'MIDDLE_CLICK': 'MIDDLE'}.get(head, 'LEFT')
                button = _canonical_mouse_button((rest or default) or default)
                if button.endswith('CLICK'):
                    button = button[:-5] or 'LEFT'
                if button not in MOUSE_BUTTONS:
                    self.errors.append(
                        f"Line {line_num}: unknown mouse button '{button}'")
                    continue
                nodes.append({'type': 'mouse_click', 'button': button,
                              'line': line_num})
                continue

            if head in ('MOUSE_PRESS', 'MOUSEPRESS', 'MOUSE_RELEASE',
                        'MOUSERELEASE'):
                button = _canonical_mouse_button((rest or 'LEFT').strip() or 'LEFT')
                if button not in MOUSE_BUTTONS:
                    self.errors.append(
                        f"Line {line_num}: unknown mouse button '{button}'")
                    continue
                nodes.append({'type': 'mouse_button', 'button': button,
                              'down': head in ('MOUSE_PRESS', 'MOUSEPRESS'),
                              'line': line_num})
                continue

            call = _CALL_RE.match(line)
            if call:
                arguments = [self._parse_expr(a, line_num)
                             for a in _split_args(call.group(2))]
                nodes.append({'type': 'call', 'name': call.group(1).upper(),
                              'args': arguments, 'line': line_num})
                continue

            node = self._key_node(head, rest, line_num)
            if node:
                nodes.append(node)

        return nodes, i, '', None

    def _key_node(self, command: str, arg: Optional[str], line_num: int):
        """Build a key-press node: ``ENTER``, ``GUI r``, ``CTRL-ALT t``, ...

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
        for index, tok in enumerate(tokens):
            upper = tok.upper()
            canonical = _canonical_modifier(tok)
            if canonical in MODIFIERS:
                mods |= MODIFIERS[canonical]
                continue
            key = KEY_ALIASES.get(upper, upper)
            if key not in HID_KEYCODES:
                what = 'command' if index == 0 else 'key'
                self.errors.append(f"Line {line_num}: Unknown {what} '{upper}'")
                return None
            break

        if mods:
            return {'type': 'key_with_modifier', 'key': key, 'modifiers': mods}
        if key is None:
            self.errors.append(f"Line {line_num}: Unknown command '{command}'")
            return None
        return {'type': 'key', 'key': key}

    @staticmethod
    def _flatten(nodes):
        """Yield every keystroke node in source order, for preview/counting."""
        for node in nodes:
            kind = node['type']
            if kind == 'if':
                for _cond, body in node['branches']:
                    yield from RubberDuckyScript._flatten(body)
                if node['else']:
                    yield from RubberDuckyScript._flatten(node['else'])
            elif kind in ('while', 'function'):
                yield from RubberDuckyScript._flatten(node['body'])
            elif kind in _OP_TYPES:
                yield node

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

        self._program = list(self.commands)
        return len(self.errors) == 0

    def _parse_key_combo(self, combo: str):
        """Parse key combinations like 'CTRL+C' or 'ALT+F4'"""
        parts = combo.split('+')
        modifiers = 0
        key = None

        for part in parts:
            part = part.upper().strip()
            if _canonical_modifier(part) in MODIFIERS:
                modifiers |= MODIFIERS[_canonical_modifier(part)]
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
        """Generate a human-readable preview of the script's keystrokes."""
        preview = []

        for i, cmd in enumerate(self.commands, 1):
            kind = cmd['type']
            if kind == 'delay':
                ms = cmd.get('ms')
                preview.append(f"{i}. Wait <expression>ms"
                               if isinstance(ms, tuple) else f"{i}. Wait {ms}ms")

            elif kind == 'string':
                text = cmd['text'][:50]
                if len(cmd['text']) > 50:
                    text += "..."
                preview.append(f"{i}. Type: {text}")

            elif kind == 'key':
                preview.append(f"{i}. Press: {cmd['key']}")

            elif kind == 'key_with_modifier':
                mods = [k for k, v in MODIFIERS.items() if cmd['modifiers'] & v]
                combo = '+'.join(mods + ([cmd['key']] if cmd.get('key') else []))
                preview.append(f"{i}. Press: {combo}")

            elif kind == 'hold':
                preview.append(f"{i}. Hold: {cmd['key']}")

            elif kind == 'release':
                preview.append(f"{i}. Release: {cmd['key']}")

            elif kind == 'random_char':
                preview.append(f"{i}. Type random: {cmd.get('label', 'CHAR')}")

            elif kind == 'mouse_move':
                preview.append(
                    f"{i}. Mouse move: {_preview_value(cmd.get('x'))}, "
                    f"{_preview_value(cmd.get('y'))}")

            elif kind == 'mouse_click':
                preview.append(f"{i}. Mouse click: {cmd.get('button')}")

            elif kind == 'mouse_scroll':
                preview.append(
                    f"{i}. Mouse scroll: {_preview_value(cmd.get('amount'))}")

            elif kind == 'mouse_button':
                action = 'press' if cmd.get('down') else 'release'
                preview.append(f"{i}. Mouse {action}: {cmd.get('button')}")

            elif kind == 'wait_lock':
                mode = {'on': 'on', 'off': 'off'}.get(cmd.get('mode'),
                                                      'to change')
                preview.append(f"{i}. Wait for {cmd.get('lock')} lock {mode}")

            elif kind == 'save_lock':
                preview.append(f"{i}. Save host lock-key state")

            elif kind == 'restore_lock':
                preview.append(f"{i}. Restore host lock-key state")

        if self.errors:
            preview.append("\n⚠ Parsing Errors:")
            for err in self.errors:
                preview.append(f"  - {err}")
        if self.warnings:
            preview.append("\n⚠ Warnings:")
            for warn in self.warnings:
                preview.append(f"  - {warn}")

        return "\n".join(preview)

    def execute_on_ble_hid(self, hid, timeout: int = 30) -> Dict:
        """Execute parsed payload over an experimental BLE HID peripheral.

        This reuses the Ducky parser/executor but sends HID reports through a
        BleHidPeripheral instead of /dev/hidg*. It is opt-in and best-effort:
        hosts that do not send LED lock reports cannot satisfy WAIT_FOR_*_LOCK
        commands over BLE HID and will fail loudly (USB gadget may also time out
        when no LED feedback is available).
        """
        class _KbdShim:
            def __init__(self, hidp):
                self.hidp = hidp
            def write(self, data):
                b = bytes(data)
                if len(b) == 8:
                    mods = b[0]
                    keys = [k for k in b[2:8] if k]
                    self.hidp.send_keyboard(mods, keys)
                return len(b)
            def flush(self):
                return None
        class _MouseShim:
            def __init__(self, hidp):
                self.hidp = hidp
            def write(self, data):
                b = bytes(data)
                if len(b) == 4:
                    self.hidp.send_mouse(b[0], b[1] if b[1] < 128 else b[1]-256,
                                         b[2] if b[2] < 128 else b[2]-256,
                                         b[3] if b[3] < 128 else b[3]-256)
                return len(b)
            def flush(self):
                return None
            def close(self):
                return None

        self._ble_hid_transport = hid
        self._keyboard_path = 'blehid:'
        # Monkeypatch mouse handle resolution to use BLE HID shim.
        orig_mouse_handle = self._mouse_handle
        orig_close_mouse = self._close_mouse
        def _ble_mouse_handle(_keyboard_fh):
            if self._mouse_fh is None:
                self._mouse_fh = _MouseShim(hid)
            return self._mouse_fh
        def _ble_close_mouse():
            fh = self._mouse_fh
            held = self._held_mouse
            self._mouse_fh = None
            self._held_mouse = 0
            if fh is not None and held:
                try:
                    hid.send_mouse(0, 0, 0, 0)
                except Exception:
                    pass
        self._mouse_handle = _ble_mouse_handle
        self._close_mouse = _ble_close_mouse
        try:
            # Reuse execute_on_device state machine by faking a device path.
            # We bypass file-open by running the core directly.
            state = {
                'executed': 0,
                'start': time.time(),
                'timeout': timeout,
                'depth': 0,
                'iterations': 0,
            }
            self._vars = {}
            self._rand_min = 0
            self._rand_max = 9
            self._held_mods = 0
            self._held_keys = []
            self._held_mouse = 0
            self._mouse_fh = None
            self._lock_state = None
            self._saved_lock_state = None
            self._received_led_reply = False
            program = self._program if self._program is not None else list(self.commands)
            restarts = 0
            fh = _KbdShim(hid)
            self._fh = fh
            try:
                while True:
                    try:
                        self._run(program, fh, state)
                        break
                    except _RestartSignal:
                        restarts += 1
                        if restarts > 100:
                            raise DuckyError("RESTART_PAYLOAD loop limit reached")
                        self._vars = {}
                        self._held_mods = 0
                        self._held_keys = []
                        self._held_mouse = 0
            finally:
                self._fh = None
                self._close_mouse()
            return {'success': True, 'executed': state['executed']}
        except _StopSignal:
            return {'success': True, 'executed': state.get('executed', 0), 'stopped': True}
        except _TimeoutSignal:
            return {'success': False, 'executed': state.get('executed', 0), 'error': f"Timeout after {state.get('executed', 0)} commands"}
        except _ReturnSignal:
            return {'success': False, 'executed': state.get('executed', 0), 'error': "RETURN outside of a function"}
        except DuckyError as e:
            return {'success': False, 'executed': state.get('executed', 0), 'error': str(e)}
        except Exception as e:
            logger.error(f"BLE HID script execution error: {e}")
            return {'success': False, 'executed': state.get('executed', 0), 'error': str(e)}
        finally:
            self._ble_hid_transport = None
            self._keyboard_path = ''
            self._mouse_handle = orig_mouse_handle
            self._close_mouse = orig_close_mouse

    def execute_on_device(self, device_path: str, timeout: int = 30) -> Dict:
        """Execute the parsed payload on a USB HID keyboard gadget.

        Walks the statement tree in ``self._program`` with ``self._vars`` as the
        variable store. Control flow, functions and ``$VAR`` expansion happen at
        run time; a flat 1.0 payload is just a list of keystroke nodes and runs
        exactly as it did before control flow existed.

        Args:
            device_path: Path to the HID gadget node (``/dev/hidg0``) that
                emulates a keyboard to the connected host.
            timeout: Max execution time in seconds

        Returns:
            Dict with execution status and result
        """
        if not os.path.exists(device_path):
            return {'success': False, 'error': f"Device not found: {device_path}"}

        state = {
            'executed': 0,
            'start': time.time(),
            'timeout': timeout,
            'depth': 0,
            'iterations': 0,
        }
        self._vars = {}
        self._rand_min = 0
        self._rand_max = 9
        self._held_mods = 0
        self._held_keys = []
        self._held_mouse = 0
        self._keyboard_path = device_path
        self._mouse_fh = None
        self._lock_state = None
        self._saved_lock_state = None
        self._received_led_reply = False

        program = self._program if self._program is not None else list(self.commands)
        restarts = 0

        try:
            # Open the gadget node once and stream every report through it.
            # Re-opening per keystroke would truncate/reset the endpoint; a
            # single unbuffered handle is both correct and faster. r+b (not
            # wb) so host LED output reports remain readable on the same fd
            # for OS probing (see detect_host_os).
            with open(device_path, 'r+b', buffering=0) as fh:
                self._fh = fh
                try:
                    # Seed lock state from any LED report the host already
                    # queued (e.g. sent at enumeration), and remember it for
                    # $_SAVED_* / RESTORE_HOST_KEYBOARD_LOCK_STATE.
                    self._poll_host_leds()
                    if self._lock_state is not None:
                        self._saved_lock_state = self._lock_state
                    while True:
                        try:
                            self._run(program, fh, state)
                            break
                        except _RestartSignal:
                            restarts += 1
                            if restarts > 100:
                                raise DuckyError("RESTART_PAYLOAD loop limit reached")
                            self._vars = {}
                            self._held_mods = 0
                            self._held_keys = []
                            self._held_mouse = 0
                finally:
                    self._fh = None
                    self._close_mouse()
                self._keyboard_path = ''
        except _StopSignal:
            pass
        except _TimeoutSignal:
            return {
                'success': False,
                'executed': state['executed'],
                'error': f"Timeout after {state['executed']} commands",
            }
        except _ReturnSignal:
            return {
                'success': False,
                'executed': state['executed'],
                'error': "RETURN outside of a function",
            }
        except DuckyError as e:
            return {
                'success': False,
                'executed': state['executed'],
                'error': str(e),
            }
        except Exception as e:
            logger.error(f"Script execution error: {e}")
            return {
                'success': False,
                'executed': state['executed'],
                'error': str(e),
            }

        return {
            'success': True,
            'executed': state['executed'],
            'total': max(len(self.commands), state['executed']),
        }

    # -- interpreter --------------------------------------------------------

    def _run(self, nodes, fh, state):
        for node in nodes:
            self._exec_node(node, fh, state)

    def _exec_node(self, node, fh, state):
        kind = node['type']

        if kind in _OP_TYPES:
            self._emit(node, fh, state)
            return

        if kind == 'var':
            self._vars[node['name']] = self._eval(node['expr'], state)
            return

        if kind == 'assign':
            value = self._eval(node['expr'], state)
            name = node['name']
            if name == '$_RANDOM_MIN':
                self._rand_min = _as_int(value)
            elif name == '$_RANDOM_MAX':
                self._rand_max = _as_int(value)
            else:
                self._vars[name] = value
            return

        if kind == 'if':
            for cond, body in node['branches']:
                if _truthy(self._eval(cond, state)):
                    self._run(body, fh, state)
                    return
            if node['else']:
                self._run(node['else'], fh, state)
            return

        if kind == 'while':
            while _truthy(self._eval(node['cond'], state)):
                state['iterations'] += 1
                limit = 200_000 if self._dry_run else 2_000_000
                if state['iterations'] > limit:
                    raise DuckyError(
                        f"Line {node['line']}: loop iteration limit reached")
                if time.time() - state['start'] > state['timeout']:
                    raise _TimeoutSignal()
                self._run(node['body'], fh, state)
            return

        if kind == 'function':
            return

        if kind == 'call':
            args = [self._eval(a, state) for a in node['args']]
            self._call_function(node['name'], args, fh, state)
            return

        if kind == 'return':
            value = self._eval(node['expr'], state) if node['expr'] else None
            raise _ReturnSignal(value)

        if kind == 'stop':
            raise _StopSignal()

        if kind == 'restart':
            raise _RestartSignal()

        raise DuckyError(f"Unknown statement type '{kind}'")

    def _emit(self, node, fh, state):
        if time.time() - state['start'] > state['timeout']:
            raise _TimeoutSignal()

        kind = node['type']
        if kind == 'delay':
            milliseconds = self._delay_ms(node, state)
            if self._dry_run:
                self._sim_seconds += milliseconds / 1000.0
                self._sim_record({'type': 'delay', 'ms': milliseconds})
            else:
                time.sleep(milliseconds / 1000.0)
        elif kind == 'string':
            self._send_string(fh, self._expand_text(node['text']))
        elif kind == 'key':
            self._send_key(fh, node['key'])
        elif kind == 'key_with_modifier':
            self._send_key_with_modifier(fh, node.get('key'), node['modifiers'])
        elif kind == 'hold':
            self._hold_key(fh, node['key'])
        elif kind == 'release':
            self._release_key(fh, node['key'])
        elif kind == 'random_char':
            self._send_char(fh, random.choice(node['charset']))
        elif kind == 'mouse_move':
            self._mouse_move(fh, self._eval(node['x'], state),
                             self._eval(node['y'], state))
        elif kind == 'mouse_click':
            self._mouse_click(fh, node['button'])
        elif kind == 'mouse_scroll':
            self._mouse_scroll(fh, self._eval(node['amount'], state))
        elif kind == 'mouse_button':
            self._mouse_button(fh, node['button'], node['down'])
        elif kind == 'wait_lock':
            if self._dry_run:
                self._sim_record({'type': 'wait_lock',
                                  'lock': node['lock'], 'mode': node['mode']})
            else:
                self._wait_for_lock(fh, node['lock'], node['mode'], state)
        elif kind == 'save_lock':
            if self._dry_run:
                self._sim_record({'type': 'save_lock'})
            else:
                self._save_lock_state()
        elif kind == 'restore_lock':
            if self._dry_run:
                self._sim_record({'type': 'restore_lock'})
            else:
                self._restore_lock_state(fh)

        state['executed'] += 1

        # DEFAULT_DELAY is the breathing room between commands; an explicit
        # DELAY or host-state wait/state command does not get an extra pause.
        if self.default_delay and kind not in ('delay', 'wait_lock',
                                               'save_lock', 'restore_lock'):
            if self._dry_run:
                self._sim_seconds += self.default_delay / 1000.0
            else:
                time.sleep(self.default_delay / 1000.0)

    def _delay_ms(self, node, state) -> int:
        milliseconds = node['ms']
        if isinstance(milliseconds, tuple):
            milliseconds = self._eval(milliseconds, state)
        return max(0, _as_int(milliseconds))

    def _eval(self, node, state):
        kind = node[0]

        if kind in ('num', 'str'):
            return node[1]

        if kind == 'var':
            name = node[1]
            if name in self._vars:
                return self._vars[name]
            if name.startswith('$_'):
                return self._internal(name)
            raise DuckyError(f"Undefined variable '{name}'")

        if kind == 'un':
            op = node[1]
            value = self._eval(node[2], state)
            if op == '-':
                return -_as_int(value)
            if op == '+':
                return _as_int(value)
            if op == '!':
                return 0 if _truthy(value) else 1
            if op == '~':
                return ~_as_int(value)
            raise DuckyError(f"Unknown unary operator '{op}'")

        if kind == 'bin':
            op = node[1]
            if op == '&&':
                if not _truthy(self._eval(node[2], state)):
                    return 0
                return 1 if _truthy(self._eval(node[3], state)) else 0
            if op == '||':
                if _truthy(self._eval(node[2], state)):
                    return 1
                return 1 if _truthy(self._eval(node[3], state)) else 0
            return self._binary(op, self._eval(node[2], state),
                                self._eval(node[3], state))

        if kind == 'call':
            args = [self._eval(a, state) for a in node[2]]
            return self._call_function(node[1], args, self._fh, state)

        raise DuckyError("Malformed expression")

    @staticmethod
    def _binary(op, left, right):
        if op == '+':
            if isinstance(left, str) or isinstance(right, str):
                return f"{left}{right}"
            return _as_int(left) + _as_int(right)

        if op in ('-', '*', '/', '%', '^', '<<', '>>', '&', '|'):
            lhs = _as_int(left)
            rhs = _as_int(right)
            if op == '-':
                return lhs - rhs
            if op == '*':
                return lhs * rhs
            if op == '/':
                if rhs == 0:
                    raise DuckyError("Division by zero")
                quotient = abs(lhs) // abs(rhs)
                return -quotient if (lhs < 0) != (rhs < 0) else quotient
            if op == '%':
                if rhs == 0:
                    raise DuckyError("Modulo by zero")
                return lhs % rhs
            if op == '^':
                if rhs < 0:
                    raise DuckyError("Negative exponent")
                if rhs > 64:
                    raise DuckyError("Exponent too large")
                return lhs ** rhs
            if op == '<<':
                return lhs << rhs if rhs >= 0 else 0
            if op == '>>':
                return lhs >> rhs if rhs >= 0 else 0
            if op == '&':
                return lhs & rhs
            return lhs | rhs

        if op in ('==', '!=', '<', '>', '<=', '>='):
            if isinstance(left, str) or isinstance(right, str):
                lhs, rhs = str(left), str(right)
            else:
                lhs, rhs = _as_int(left), _as_int(right)
            result = {
                '==': lhs == rhs, '!=': lhs != rhs, '<': lhs < rhs,
                '>': lhs > rhs, '<=': lhs <= rhs, '>=': lhs >= rhs,
            }[op]
            return 1 if result else 0

        raise DuckyError(f"Unknown operator '{op}'")

    _VAR_IN_TEXT = re.compile(r'\$([A-Za-z_][A-Za-z0-9_]*)')

    def _expand_text(self, text: str) -> str:
        """Substitute defined ``$VAR`` / ``$_INTERNAL`` names inside a STRING.

        Unknown ``$names`` are left untouched: payloads routinely type literal
        shell text such as ``$env:USERPROFILE`` that must not be eaten.
        """
        def replace(match):
            name = '$' + match.group(1).upper()
            if name in self._vars:
                return str(self._vars[name])
            if name.startswith('$_'):
                return str(self._internal(name))
            return match.group(0)

        return self._VAR_IN_TEXT.sub(replace, text)

    def _internal(self, name: str):
        if name == '$_RANDOM_INT':
            low, high = self._rand_min, self._rand_max
            if low > high:
                low, high = high, low
            return random.randint(low, high)
        if name == '$_RANDOM_MIN':
            return self._rand_min
        if name == '$_RANDOM_MAX':
            return self._rand_max
        if name == '$_CURRENT_ATTACKMODE':
            return 1                      # HID is the gadget's only mode
        if name == '$_SYSTEM_LEDS_ENABLED':
            return 1
        if name == '$_RECEIVED_HOST_LOCK_LED_REPLY':
            self._poll_host_leds()
            return 1 if self._received_led_reply else 0
        lock_vars = {
            '$_CAPSLOCK_ON': ('caps', False),
            '$_NUMLOCK_ON': ('num', False),
            '$_SCROLLLOCK_ON': ('scroll', False),
            '$_SAVED_CAPSLOCK_ON': ('caps', True),
            '$_SAVED_NUMLOCK_ON': ('num', True),
            '$_SAVED_SCROLLLOCK_ON': ('scroll', True),
        }
        if name in lock_vars:
            self._poll_host_leds()
            lock, saved = lock_vars[name]
            state_bits = self._saved_lock_state if saved else self._lock_state
            return 1 if (state_bits is not None
                         and state_bits & _LOCK_LED_BITS[lock]) else 0
        # Other optional host-fed internals are reported as off rather than
        # failing a payload that merely tests them.
        return 0

    def _poll_host_leds(self) -> None:
        """Consume any queued host LED output reports without blocking."""
        if self._dry_run:
            return
        if getattr(self, '_ble_hid_transport', None) is not None:
            return
        fh = self._fh
        if fh is None:
            return
        try:
            fd = fh.fileno()
        except Exception:
            return
        reports = _drain_led_reports(fd)
        if reports:
            self._apply_led_reports(reports)

    def _apply_led_reports(self, reports) -> None:
        for raw in reports:
            self._lock_state = raw & 0xFF
            self._received_led_reply = True

    def _save_lock_state(self) -> None:
        self._poll_host_leds()
        self._saved_lock_state = (self._lock_state
                                  if self._lock_state is not None else 0)

    def _restore_lock_state(self, fh) -> None:
        """Toggle host lock keys whose current state differs from saved."""
        self._poll_host_leds()
        if self._lock_state is None or self._saved_lock_state is None:
            return
        changed = False
        for lock, key in (('caps', 'CAPSLOCK'), ('num', 'NUMLOCK'),
                          ('scroll', 'SCROLLLOCK')):
            bit = _LOCK_LED_BITS[lock]
            if (self._lock_state & bit) != (self._saved_lock_state & bit):
                self._send_key(fh, key)
                self._lock_state ^= bit
                changed = True
        if changed:
            self._poll_host_leds()

    def _wait_for_lock(self, fh, lock: str, mode: str, state) -> None:
        """Block until the host reports the requested lock-key state/change."""
        bit = _LOCK_LED_BITS[lock]
        self._poll_host_leds()
        current = self._lock_state
        if mode == 'on' and current is not None and (current & bit):
            return
        if mode == 'off' and current is not None and not (current & bit):
            return
        baseline = bool(current & bit) if current is not None else None
        deadline = state['start'] + state['timeout']
        try:
            fd = fh.fileno()
        except Exception as e:
            raise DuckyError(f"Cannot wait for {lock} lock: {e}")
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise _TimeoutSignal()
            try:
                ready, _, _ = select.select([fd], [], [],
                                            min(remaining, 0.1))
            except (OSError, ValueError) as e:
                raise DuckyError(f"Cannot wait for {lock} lock: {e}")
            if not ready:
                continue
            try:
                chunk = os.read(fd, 64)
            except BlockingIOError:
                continue
            except OSError as e:
                raise DuckyError(f"Cannot wait for {lock} lock: {e}")
            if not chunk:
                raise DuckyError(
                    f"HID gadget closed while waiting for {lock} lock")
            matched = False
            for raw in chunk:
                self._lock_state = raw & 0xFF
                self._received_led_reply = True
                now = bool(self._lock_state & bit)
                if mode == 'on' and now:
                    matched = True
                elif mode == 'off' and not now:
                    matched = True
                elif mode == 'change':
                    if baseline is None:
                        baseline = now
                    elif now != baseline:
                        matched = True
            if matched:
                return

    def _call_function(self, name, values, fh, state):
        function = self._functions.get(name)
        if not function:
            raise DuckyError(f"Unknown function '{name}'")
        params = function['params']
        if len(values) != len(params):
            raise DuckyError(
                f"Function '{name}' expects {len(params)} argument(s), got {len(values)}")
        if state['depth'] >= 32:
            raise DuckyError(f"Function recursion limit reached in '{name}'")

        saved = {}
        for param, value in zip(params, values):
            saved[param] = self._vars.get(param, _MISSING)
            self._vars[param] = value
        state['depth'] += 1
        try:
            self._run(function['body'], fh, state)
        except _ReturnSignal as signal:
            return signal.value
        finally:
            state['depth'] -= 1
            for param, old in saved.items():
                if old is _MISSING:
                    self._vars.pop(param, None)
                else:
                    self._vars[param] = old
        return None

    # -- dry-run simulation -------------------------------------------------

    SIM_MAX_EVENTS = 10_000
    SIM_MAX_CHARS = 20_000

    def _sim_record(self, event: Dict):
        if event['type'] == 'string':
            if self._sim_events and self._sim_events[-1]['type'] == 'string':
                self._sim_events[-1]['text'] += event['text']
                return
        self._sim_events.append(event)
        if len(self._sim_events) > self.SIM_MAX_EVENTS:
            raise DuckyError(
                "Simulation limit reached (possible infinite loop); "
                "aborting dry run")

    def _sim_type_char(self, char: str):
        self._sim_chars += 1
        if self._sim_chars > self.SIM_MAX_CHARS:
            raise DuckyError(
                "Simulation limit reached (possible infinite loop); "
                "aborting dry run")
        if resolve_char(char)[0] is None:
            self._sim_record({'type': 'unmapped', 'char': char})
        else:
            self._sim_record({'type': 'string', 'text': char})
        self._sim_seconds += 0.02

    def simulate(self, timeout: int = 10) -> Dict:
        """Run the payload against recorders instead of a HID device.

        This is the dry-run behind the workspace's Check button: it catches
        runtime failures (undefined variables, division by zero, runaway
        loops) and reports exactly what would be typed plus an estimated
        wall-clock duration, without touching any hardware. ``RANDOM_*``
        commands and ``$_RANDOM_INT`` produce fresh random values, as they
        would on a real run.
        """
        program = self._program if self._program is not None else list(self.commands)
        self._vars = {}
        self._rand_min = 0
        self._rand_max = 9
        self._held_mods = 0
        self._held_keys = []
        self._held_mouse = 0
        self._dry_run = True
        self._sim_seconds = 0.0
        self._sim_events = []
        self._sim_chars = 0
        self._lock_state = None
        self._saved_lock_state = None
        self._received_led_reply = False
        state = {
            'executed': 0, 'start': time.time(), 'timeout': timeout,
            'depth': 0, 'iterations': 0,
        }
        fh = io.BytesIO()
        self._fh = fh

        def record_string(_fh, text):
            for char in text:
                self._sim_type_char(char)

        def record_char(_fh, char):
            self._sim_type_char(char)

        def record_key(_fh, key):
            self._sim_record({'type': 'key', 'key': key})
            self._sim_seconds += 0.01

        def record_key_mod(_fh, key, modifiers):
            self._sim_record({'type': 'key_with_modifier', 'key': key,
                              'modifiers': modifiers})
            self._sim_seconds += 0.01

        def record_mouse_move(_fh, dx, dy):
            self._sim_record({'type': 'mouse_move',
                              'x': _as_int(dx), 'y': _as_int(dy)})
            self._sim_seconds += 0.01

        def record_mouse_click(_fh, button):
            self._sim_record({'type': 'mouse_click', 'button': button})
            self._sim_seconds += 0.01

        def record_mouse_scroll(_fh, amount):
            self._sim_record({'type': 'mouse_scroll', 'amount': _as_int(amount)})
            self._sim_seconds += 0.01

        def record_mouse_button(_fh, button, down):
            self._sim_record({'type': 'mouse_button', 'button': button,
                              'down': bool(down)})
            self._sim_seconds += 0.01

        originals = {}
        error = ''
        try:
            for name, fn in (('_send_string', record_string),
                             ('_send_char', record_char),
                             ('_send_key', record_key),
                             ('_send_key_with_modifier', record_key_mod),
                             ('_mouse_move', record_mouse_move),
                             ('_mouse_click', record_mouse_click),
                             ('_mouse_scroll', record_mouse_scroll),
                             ('_mouse_button', record_mouse_button)):
                originals[name] = self.__dict__.get(name, _MISSING)
                setattr(self, name, fn)
            original_hold = self._hold_key
            original_release = self._release_key

            def record_hold(_fh, key):
                self._sim_record({'type': 'hold', 'key': key})
                original_hold(_fh, key)

            def record_release(_fh, key):
                self._sim_record({'type': 'release', 'key': key})
                original_release(_fh, key)

            # HOLD/RELEASE ride on _report() writes to the dummy handle, so
            # the real implementations stay in charge of held-key state.
            self._hold_key = record_hold
            self._release_key = record_release
            for name in ('_hold_key', '_release_key'):
                originals[name] = _MISSING

            restarts = 0
            try:
                while True:
                    try:
                        self._run(program, fh, state)
                        break
                    except _RestartSignal:
                        restarts += 1
                        if restarts > 100:
                            raise DuckyError("RESTART_PAYLOAD loop limit reached")
                        self._vars = {}
                        self._held_mods = 0
                        self._held_keys = []
                        self._held_mouse = 0
            except _StopSignal:
                pass
            except _TimeoutSignal:
                error = "Simulation timed out (possible infinite loop)"
            except _ReturnSignal:
                error = "RETURN outside of a function"
            except DuckyError as e:
                error = str(e)
        except Exception as e:  # never let a dry run take the webapp down
            error = str(e)
        finally:
            for name, original in originals.items():
                if original is _MISSING:
                    self.__dict__.pop(name, None)
                else:
                    self.__dict__[name] = original
            self._dry_run = False
            self._fh = None

        typed = ''.join(e.get('text', '') for e in self._sim_events
                        if e['type'] == 'string')
        summary = summarize_simulation_events(self._sim_events)
        summary['typed_chars'] = self._sim_chars
        return {
            'success': not error,
            'error': error,
            'executed': state['executed'],
            'estimated_seconds': round(self._sim_seconds, 3),
            'typed_text': typed[:5000],
            'typed_chars': self._sim_chars,
            'events': self._sim_events[:200],
            'events_truncated': len(self._sim_events) > 200,
            'summary': summary,
            'variables': {k: v for k, v in self._vars.items()
                          if isinstance(v, (int, str))},
        }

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

    def _report(self, keycode, modifiers: int) -> bytes:
        """Build one boot-keyboard report, including any HOLD-ed keys."""
        mods = modifiers | self._held_mods
        keys = [HID_KEYCODES[k] for k in self._held_keys if k in HID_KEYCODES]
        if keycode is not None:
            keys = keys + [keycode]
        keys = keys[:6]
        return bytes([mods, 0] + keys + [0] * (6 - len(keys)))

    def _write_report(self, fh, keycode: int, modifiers: int):
        """Write one press+release to an open HID gadget handle.

        Standard USB boot-keyboard report:
        [Modifier, Reserved, Key1..Key6]
        """
        fh.write(self._report(keycode, modifiers))   # press
        time.sleep(0.01)
        fh.write(self._report(None, 0))              # release (held keys stay down)

    # -- mouse HID (companion boot-mouse gadget) ----------------------------

    def _resolve_mouse_device(self, keyboard_device: str) -> Optional[str]:
        """Find the companion HID mouse gadget node.

        ``RAGNAR_HID_MOUSE_DEVICE`` or ``mouse_device`` in
        ``data/rubber_ducky.json`` wins. Otherwise the first ``/dev/hidg*`` node
        that is not the keyboard gadget is used. The USB gadget must expose a
        second HID function (mouse) for such a node to exist.
        """
        env = os.environ.get('RAGNAR_HID_MOUSE_DEVICE')
        if env:
            return env
        try:
            cfg = _load_config()
            if cfg.get('mouse_device'):
                return str(cfg['mouse_device'])
        except Exception:
            pass
        try:
            kbd = os.path.realpath(keyboard_device)
        except Exception:
            kbd = keyboard_device
        for node in sorted(Path('/dev').glob('hidg*')):
            try:
                if os.path.realpath(str(node)) == kbd:
                    continue
            except Exception:
                continue
            return str(node)
        return None

    def _mouse_handle(self, keyboard_fh):
        """Return the handle to write boot-mouse reports to."""
        if self._dry_run:
            return keyboard_fh
        if self._mouse_fh is not None:
            return self._mouse_fh
        path = self._resolve_mouse_device(self._keyboard_path)
        if not path or not os.path.exists(path):
            raise DuckyError(
                "Mouse command requires a mouse HID gadget node; add a mouse "
                "function to the USB gadget or set RAGNAR_HID_MOUSE_DEVICE")
        self._mouse_fh = open(path, 'wb', buffering=0)
        return self._mouse_fh

    def _close_mouse(self):
        fh = self._mouse_fh
        held = self._held_mouse
        self._mouse_fh = None
        self._held_mouse = 0
        if fh is not None:
            if held:
                try:
                    fh.write(bytes([0, 0, 0, 0]))   # release held buttons
                except Exception:
                    pass
            try:
                fh.close()
            except Exception:
                pass

    def _write_mouse_report(self, fh, buttons: int, dx, dy, wheel):
        """Write one boot-mouse report: [buttons, x, y, wheel]."""
        target = self._mouse_handle(fh)

        def s8(value):
            value = max(-127, min(127, _as_int(value)))
            return value & 0xFF

        target.write(bytes([buttons & 0x07, s8(dx), s8(dy), s8(wheel)]))

    def _mouse_move(self, fh, dx, dy):
        dx, dy = _as_int(dx), _as_int(dy)
        if abs(dx) > MOUSE_MAX_DELTA or abs(dy) > MOUSE_MAX_DELTA:
            raise DuckyError(
                f"MOUSE_MOVE exceeds {MOUSE_MAX_DELTA} pixels per axis")
        if dx == 0 and dy == 0:
            self._write_mouse_report(fh, self._held_mouse, 0, 0, 0)
            return
        while dx or dy:
            step_x = max(-127, min(127, dx))
            step_y = max(-127, min(127, dy))
            self._write_mouse_report(fh, self._held_mouse, step_x, step_y, 0)
            dx -= step_x
            dy -= step_y

    def _mouse_click(self, fh, button: str):
        button = _canonical_mouse_button(button)
        bit = MOUSE_BUTTONS.get(button)
        if not bit:
            raise DuckyError(f"Unknown mouse button '{button}'")
        self._write_mouse_report(fh, self._held_mouse | bit, 0, 0, 0)
        time.sleep(0.01)
        self._write_mouse_report(fh, self._held_mouse, 0, 0, 0)

    def _mouse_button(self, fh, button: str, down: bool):
        button = _canonical_mouse_button(button)
        bit = MOUSE_BUTTONS.get(button)
        if not bit:
            raise DuckyError(f"Unknown mouse button '{button}'")
        if down:
            self._held_mouse |= bit
        else:
            self._held_mouse &= ~bit
        self._write_mouse_report(fh, self._held_mouse, 0, 0, 0)

    def _mouse_scroll(self, fh, amount):
        amount = _as_int(amount)
        if abs(amount) > MOUSE_MAX_DELTA:
            raise DuckyError(
                f"MOUSE_SCROLL exceeds {MOUSE_MAX_DELTA} units per command")
        if amount == 0:
            self._write_mouse_report(fh, self._held_mouse, 0, 0, 0)
            return
        while amount:
            step = max(-127, min(127, amount))
            self._write_mouse_report(fh, self._held_mouse, 0, 0, step)
            amount -= step

    def _hold_key(self, fh, token: str):
        """Start holding a key, modifier, or explicit mouse button until RELEASE.

        Bare LEFT/RIGHT remain keyboard arrow keys. Use MOUSE_LEFT /
        MOUSE_RIGHT / MOUSE_MIDDLE (or LMB / RMB / MMB) for mouse buttons.
        """
        key = _canonical_modifier(token)
        if key in MOUSE_BUTTON_ALIASES:
            self._mouse_button(fh, MOUSE_BUTTON_ALIASES[key], True)
            return
        key = KEY_ALIASES.get(key, key)
        if key in MODIFIERS:
            self._held_mods |= MODIFIERS[key]
        elif key in HID_KEYCODES:
            if key not in self._held_keys:
                self._held_keys.append(key)
        else:
            raise DuckyError(f"Unknown key '{token}'")
        fh.write(self._report(None, 0))

    def _release_key(self, fh, token: str):
        """Stop holding a key, modifier, or explicit mouse button started with HOLD."""
        key = _canonical_modifier(token)
        if key in MOUSE_BUTTON_ALIASES:
            self._mouse_button(fh, MOUSE_BUTTON_ALIASES[key], False)
            return
        key = KEY_ALIASES.get(key, key)
        if key in MODIFIERS:
            self._held_mods &= ~MODIFIERS[key]
        elif key in self._held_keys:
            self._held_keys.remove(key)
        fh.write(self._report(None, 0))


# ---------------------------------------------------------------------------
# Host OS probing via HID lock-key LED reflection.
#
# The boot-keyboard report descriptor defines a 1-byte LED output report
# (NumLock/CapsLock/ScrollLock bits), so a host that honours NUM_LOCK answers
# a NumLock press by toggling the NumLock bit and returning the new LED state
# on the gadget's interrupt-OUT endpoint, readable from /dev/hidg0. Windows
# and Linux reflect it; macOS has no NumLock concept and ignores the key.
# That separates "macOS or unknown" from "Windows or Linux" — it cannot split
# Windows from Linux (that needs the DHCP fingerprint, a later phase).
# ---------------------------------------------------------------------------
LED_NUMLOCK = 0x01
LED_CAPSLOCK = 0x02
LED_SCROLLLOCK = 0x04
_LOCK_LED_BITS = {
    'caps': LED_CAPSLOCK,
    'num': LED_NUMLOCK,
    'scroll': LED_SCROLLLOCK,
}


def _led_report_bytes(value: int) -> bytes:
    return bytes([value & 0xFF])


def _classify_led_reports(reports) -> Dict:
    """Classify a sequence of LED report bytes (ints) from a lock-key probe."""
    ints = [r & 0xFF for r in reports]
    num_bits = [1 if r & LED_NUMLOCK else 0 for r in ints]
    toggled = len(set(num_bits)) > 1
    responded = bool(ints)
    if toggled:
        os_class = 'windows_or_linux'
        likely_macos = False
        evidence = ['NUMLOCK LED report toggled in response to probe '
                    '(Windows/Linux reflect NumLock state; macOS ignores it)']
    elif responded:
        # A report came back but the NumLock bit never changed between the
        # probe press and the restore press: some other lock state moved.
        os_class = 'unknown'
        likely_macos = False
        evidence = ['LED report received, but the NumLock bit did not toggle']
    else:
        os_class = 'unknown'
        likely_macos = True
        evidence = ['no LED report within timeout after NUMLOCK probe '
                    '(consistent with macOS, which ignores NumLock; also '
                    'possible if the host swallowed the key)']
    return {
        'responded': responded,
        'toggled': toggled,
        'reports': ints,
        'os': os_class,
        'likely_macos': likely_macos,
        'evidence': evidence,
    }


def _drain_led_reports(fd, max_bytes: int = 64) -> List[int]:
    """Non-blocking drain of any already-queued LED reports."""
    reports = []
    try:
        while True:
            ready, _, _ = select.select([fd], [], [], 0)
            if not ready:
                break
            chunk = os.read(fd, max_bytes)
            if not chunk:
                break
            reports.extend(chunk)
    except (OSError, ValueError):
        pass
    return reports


def _collect_led_reports(fd, timeout: float) -> List[int]:
    """Collect LED report bytes arriving within *timeout* seconds."""
    reports = []
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            ready, _, _ = select.select([fd], [], [], remaining)
        except (OSError, ValueError):
            break
        if not ready:
            break
        try:
            chunk = os.read(fd, 64)
        except OSError:
            break
        if not chunk:
            break
        reports.extend(chunk)
    return reports


def _write_key_report(fd, keycode: int) -> None:
    press = bytes([0, 0, keycode, 0, 0, 0, 0, 0])
    os.write(fd, press)
    time.sleep(0.01)
    os.write(fd, bytes(8))


def probe_lock_keys(fd, timeout: float = 0.6, settle: float = 0.05) -> Dict:
    """Send NUMLOCK probe+restore presses on an open gadget fd and collect
    LED output reports. Two presses leave the host's NumLock state unchanged.
    """
    _drain_led_reports(fd)
    reports: List[int] = []
    try:
        _write_key_report(fd, HID_KEYCODES['NUMLOCK'])
        if settle:
            time.sleep(settle)
        reports.extend(_collect_led_reports(fd, timeout))
        # Restore press: returns NumLock to its original state (and gives a
        # second LED report whose NumLock bit should flip back).
        _write_key_report(fd, HID_KEYCODES['NUMLOCK'])
        if settle:
            time.sleep(settle)
        reports.extend(_collect_led_reports(fd, timeout))
    except OSError as e:
        result = _classify_led_reports(reports)
        result.update({'success': False, 'error': str(e)})
        return result
    result = _classify_led_reports(reports)
    result['success'] = True
    return result


def detect_host_os(device_path: str = '/dev/hidg0', timeout: float = 0.6,
                   include_dhcp: bool = True, dhcp_max_age: float = 300) -> Dict:
    """Probe the connected host's OS from HID gadget + DHCP fingerprint.

    Phase 1 signal: NUMLOCK LED reflection (below). Phase 2 signal: the most
    recent DHCPDISCOVER seen by the passive observer on the gadget
    interfaces (usb0/usb1) — fused with the LED result. ``os`` is one of
    ``windows``/``linux``/``macos``/``windows_or_linux``/``unknown`` with a
    ``confidence`` and human-readable ``evidence``. Still a hint for payload
    auto-selection, never proof of the exact OS.
    """
    base = {'success': False, 'device': device_path, 'os': 'unknown',
            'confidence': 'low', 'likely_macos': False, 'responded': False,
            'toggled': False, 'reports': [], 'evidence': [],
            'led': None, 'dhcp': None}
    dhcp = None
    if include_dhcp:
        try:
            dhcp = get_dhcp_observer().latest(max_age=dhcp_max_age)
        except Exception:
            dhcp = None
    error = None
    led = None
    if not os.path.exists(device_path):
        error = f'HID gadget node not found: {device_path}'
    else:
        fd = None
        try:
            fd = os.open(device_path, os.O_RDWR | os.O_NONBLOCK)
            led = probe_lock_keys(fd, timeout=timeout)
        except OSError as e:
            error = str(e)
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    # Fuse even when the HID probe failed: DHCP-only evidence may still
    # classify the host while returning success=False plus the HID error.
    fused = fuse_os_evidence(led, dhcp)
    base.update(fused)
    base['success'] = bool(led and led.get('success'))
    base['device'] = device_path
    if led is not None:
        base['led'] = {k: led.get(k) for k in
                       ('success', 'responded', 'toggled', 'reports', 'os', 'likely_macos')}
    if error:
        base['error'] = error
    elif led and led.get('error'):
        base['error'] = led['error']
    return base


# ---------------------------------------------------------------------------
# Phase 2: DHCPDISCOVER fingerprinting on the gadget interfaces.
#
# Passive AF_PACKET observer on usb0 (ECM) / usb1 (RNDIS): parses BOOTP/DHCP
# DISCOVER packets and classifies the sender from Option 60 (vendor class),
# Option 55 (parameter request list) and Option 12 (hostname). Windows sends
# vendor class "MSFT 5.0"; that plus the NumLock LED reflection separates
# Windows / Linux / macOS. Heuristics are deliberately conservative — weak
# signals land in ``guess`` (low confidence), not ``os``.
# ---------------------------------------------------------------------------

def parse_dhcp_discover(payload: bytes) -> Optional[Dict]:
    """Parse a BOOTP/DHCP payload (UDP data, port 67). None if not DHCP."""
    if len(payload) < 240:
        return None
    if payload[236:240] != b'\x63\x82\x53\x63':  # magic cookie
        return None
    op = payload[0]
    if op != 1:           # BOOTREQUEST only (not a server reply)
        return None
    hlen = payload[2]
    mac = ':'.join(f'{b:02x}' for b in payload[28:28 + min(hlen, 6)]) if hlen else ''
    options: Dict[int, bytes] = {}
    i = 240
    while i < len(payload):
        code = payload[i]
        if code == 0:      # padding
            i += 1
            continue
        if code == 255:    # end
            break
        if i + 2 > len(payload):
            break
        ln = payload[i + 1]
        end = i + 2 + ln
        if end > len(payload):   # truncated option: ignore it
            break
        options[code] = payload[i + 2:end]
        i = end

    def _text(code):
        raw = options.get(code)
        return raw.decode('utf-8', 'replace').strip('\x00') if raw else ''

    return {
        'op': op,
        'mac': mac,
        'message_type': options[53][0] if options.get(53) else None,
        'vendor_class': _text(60),
        'hostname': _text(12),
        'prl': list(options[55]) if 55 in options else [],
        'requested_ip': '.'.join(str(b) for b in options[50]) if 50 in options else '',
    }


def classify_dhcp_fingerprint(fp: Dict) -> Dict:
    """Heuristic OS classification from parsed DHCPDISCOVER options."""
    if not fp:
        return {'os': 'unknown', 'guess': None, 'confidence': 'low',
                'scores': {}, 'evidence': ['no DHCP fingerprint']}
    scores = {'windows': 0, 'macos': 0, 'linux': 0}
    strong = {'windows': False, 'macos': False, 'linux': False}
    evidence = []
    vc_raw = fp.get('vendor_class') or ''
    vc = vc_raw.lower()
    prl = set(fp.get('prl') or [])
    if 'msft' in vc:
        scores['windows'] += 3
        strong['windows'] = True
        evidence.append(f"DHCP Option 60 vendor class {vc_raw!r} (Microsoft)")
    if 'apple' in vc or 'aapl' in vc:
        scores['macos'] += 3
        strong['macos'] = True
        evidence.append(f"DHCP Option 60 vendor class {vc_raw!r} (Apple)")
    if (any(tok in vc for tok in ('dhcpcd', 'dhclient', 'systemd', 'udhcpc', 'busybox'))
            or re.search(r'(?<![a-z])isc(?![a-z])', vc)):
        scores['linux'] += 3
        strong['linux'] = True
        evidence.append(f"DHCP Option 60 vendor class {vc_raw!r} (Linux DHCP client)")
    if 249 in prl or 250 in prl:
        scores['windows'] += 2
        strong['windows'] = True
        evidence.append('DHCP Option 55 includes 249/250 (Microsoft classless routes)')
    if 43 in prl:
        scores['windows'] += 1
        evidence.append('DHCP Option 55 includes 43 (vendor-specific)')
    if 252 in prl:
        scores['linux'] += 1
        evidence.append('DHCP Option 55 includes 252 (proxy auto-discovery, common on Linux)')
    if 119 in prl:
        scores['linux'] += 1
        scores['macos'] += 1
        evidence.append('DHCP Option 55 includes 119 (domain search list)')
    if fp.get('hostname'):
        evidence.append(f"DHCP Option 12 hostname {fp['hostname']!r}")
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    top_os, top_score = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0
    guess = top_os if top_score > 0 and top_score > second else None
    if top_score >= 3 and top_score > second:
        os_class, confidence = top_os, 'high'
    elif top_score >= 2 and top_score > second and strong.get(top_os):
        os_class, confidence = top_os, 'medium'
    else:
        os_class, confidence = 'unknown', 'low'
    if os_class == 'unknown':
        evidence.append('DHCP options inconclusive')
    return {'os': os_class, 'guess': guess, 'confidence': confidence,
            'scores': scores, 'evidence': evidence}


def fuse_os_evidence(led: Optional[Dict], dhcp: Optional[Dict]) -> Dict:
    """Fuse the LED-reflection result with a DHCP fingerprint record."""
    led = led or {}
    evidence = list(led.get('evidence') or [])
    led_os = led.get('os') or 'unknown'
    likely_macos = bool(led.get('likely_macos'))
    os_class, confidence = led_os, ('medium' if led_os == 'windows_or_linux' else 'low')
    if dhcp:
        evidence.extend(dhcp.get('evidence') or [])
        d_os = dhcp.get('os') or 'unknown'
        d_guess = dhcp.get('guess')
        d_conf = dhcp.get('confidence') or 'low'
        if led_os == 'windows_or_linux':
            if d_os == 'windows':
                os_class, confidence = 'windows', 'high'
            elif d_os == 'linux':
                os_class, confidence = 'linux', 'high' if d_conf == 'high' else 'medium'
            elif d_os == 'macos':
                os_class, confidence = 'unknown', 'low'
                evidence.append('LED and DHCP signals conflict — treating as unknown')
            elif d_guess in ('windows', 'linux'):
                os_class, confidence = d_guess, 'low'
            # else stay windows_or_linux from the LED probe alone
        else:
            if d_os in ('windows', 'linux', 'macos'):
                os_class, confidence = d_os, d_conf
            elif d_guess == 'macos' and likely_macos:
                os_class, confidence = 'macos', 'low'
            elif d_guess in ('windows', 'linux'):
                os_class, confidence = d_guess, 'low'
    return {
        'responded': bool(led.get('responded')),
        'toggled': bool(led.get('toggled')),
        'reports': list(led.get('reports') or []),
        'os': os_class,
        'confidence': confidence,
        'likely_macos': likely_macos,
        'dhcp': dhcp,
        'evidence': evidence,
    }


class DhcpFingerprintObserver:
    """Passive DHCPDISCOVER listener on the gadget interfaces (usb0/usb1).

    Read-only packet capture (AF_PACKET). Stores the latest fingerprint per
    client MAC with its OS classification; ``detect_host_os`` fuses the
    freshest record with the LED probe. No packets are sent or answered —
    DHCP service itself is dnsmasq's job (installer opt-in, phase 2).
    """

    def __init__(self, interfaces=('usb0', 'usb1')):
        self.interfaces = tuple(interfaces)
        self._lock = threading.Lock()
        self._latest: Dict[str, Dict] = {}
        self._stop = threading.Event()
        self._sock_lock = threading.Lock()
        self._sockets: Dict[str, object] = {}
        self._threads: List[threading.Thread] = []
        self._monitor: Optional[threading.Thread] = None
        self._started = False
        self.start_error: Optional[str] = None

    # -- packet handling (pure/partly pure, unit-testable) -------------------
    def _process_frame(self, data: bytes, iface: str) -> Optional[Dict]:
        """Parse one Ethernet frame; record DISCOVERs. Returns record or None."""
        try:
            if len(data) < 14 + 20 + 8:
                return None
            ethertype = int.from_bytes(data[12:14], 'big')
            if ethertype != 0x0800:  # IPv4 only
                return None
            ip = data[14:]
            ihl = (ip[0] & 0x0F) * 4
            if ip[0] >> 4 != 4 or ihl < 20 or len(ip) < ihl + 8:
                return None
            if ip[9] != 17:  # UDP
                return None
            udp = ip[ihl:]
            sport = int.from_bytes(udp[0:2], 'big')
            dport = int.from_bytes(udp[2:4], 'big')
            if dport != 67 or sport not in (68, 0):
                return None
            fp = parse_dhcp_discover(udp[8:])
            if not fp:
                return None
            verdict = classify_dhcp_fingerprint(fp)
            record = {
                'iface': iface,
                'mac': fp.get('mac') or '',
                'hostname': fp.get('hostname') or '',
                'vendor_class': fp.get('vendor_class') or '',
                'prl': fp.get('prl') or [],
                'message_type': fp.get('message_type'),
                'os': verdict['os'],
                'guess': verdict['guess'],
                'confidence': verdict['confidence'],
                'scores': verdict['scores'],
                'evidence': verdict['evidence'],
                'ts': time.time(),
            }
            if record['message_type'] == 1 and record['mac']:  # DISCOVER only
                with self._lock:
                    self._latest[record['mac']] = record
                    # Bound memory: keep at most 16 recent clients.
                    while len(self._latest) > 16:
                        oldest = min(self._latest, key=lambda m: self._latest[m]['ts'])
                        del self._latest[oldest]
                return record
            return None
        except Exception:
            return None

    def _clear_interface_records(self, iface: str):
        """Forget fingerprints from *iface* (link down / host replugged)."""
        with self._lock:
            for mac in [m for m, r in self._latest.items()
                        if r.get('iface') == iface]:
                del self._latest[mac]

    @staticmethod
    def _carrier_state(iface: str) -> Optional[bool]:
        """Read sysfs carrier: True/False, or None when unavailable."""
        if not iface:
            return None
        try:
            with open(f'/sys/class/net/{iface}/carrier', 'r') as fh:
                return fh.read().strip() == '1'
        except OSError:
            return None

    def latest(self, max_age: float = 300) -> Optional[Dict]:
        """Newest fingerprint record from a connected gadget interface.

        Records older than *max_age* are ignored, and records from an
        interface whose link/carrier is down are dropped so a host seen
        earlier cannot override the host that is connected now.
        """
        now = time.time()
        with self._lock:
            snapshot = list(self._latest.values())
        records = []
        down_ifaces = set()
        carrier_cache: Dict[str, Optional[bool]] = {}
        for r in snapshot:
            if now - r.get('ts', 0) > max_age:
                continue
            iface = r.get('iface') or ''
            if iface not in carrier_cache:
                carrier_cache[iface] = self._carrier_state(iface)
            if carrier_cache[iface] is False:
                down_ifaces.add(iface)
                continue
            records.append(r)
        if down_ifaces:
            with self._lock:
                for mac in [m for m, r in self._latest.items()
                            if r.get('iface') in down_ifaces]:
                    del self._latest[mac]
        if not records:
            return None
        return max(records, key=lambda r: r.get('ts', 0))

    # -- capture loop ---------------------------------------------------------
    def _loop(self, sock, iface):
        import select as _select
        try:
            while not self._stop.is_set():
                try:
                    ready, _, _ = _select.select([sock], [], [], 1.0)
                except (OSError, ValueError):
                    return
                if not ready:
                    continue
                try:
                    data = sock.recv(65535)
                except OSError:
                    return
                if data:
                    self._process_frame(data, iface)
        finally:
            # Interface disappeared (gadget rebind/reboot) or socket error:
            # forget it and its fingerprints so the monitor can re-attach
            # when the netdev is back without stale DHCP evidence.
            with self._sock_lock:
                if self._sockets.get(iface) is sock:
                    del self._sockets[iface]
            self._clear_interface_records(iface)
            try:
                sock.close()
            except OSError:
                pass

    def _attach_interface(self, iface) -> bool:
        """Try to bind one AF_PACKET socket for *iface*; False if absent."""
        if self._stop.is_set():
            return False
        with self._sock_lock:
            if iface in self._sockets:
                return False
        sock = None
        try:
            import socket as _socket
            sock = _socket.socket(_socket.AF_PACKET, _socket.SOCK_RAW,
                                  _socket.htons(0x0800))
            sock.bind((iface, 0x0800))
        except (OSError, AttributeError):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            return False
        with self._sock_lock:
            if iface in self._sockets or self._stop.is_set():
                try:
                    sock.close()
                except OSError:
                    pass
                return False
            self._sockets[iface] = sock
        # Re-attaching means the netdev (re)appeared, likely a replug or
        # gadget rebind: drop fingerprints left over from a previous host.
        self._clear_interface_records(iface)
        t = threading.Thread(target=self._loop, args=(sock, iface),
                             name=f'dhcp-observer-{iface}', daemon=True)
        t.start()
        self._threads = [th for th in self._threads if th.is_alive()]
        self._threads.append(t)
        return True

    def _monitor_loop(self):
        # Gadget netdevs can appear after boot (usb-gadget.service / live
        # RNDIS opt-in): keep probing missing interfaces so DHCPDISCOVER on
        # usb1 is not silently missed because the observer started first.
        while not self._stop.wait(2.0):
            for iface in self.interfaces:
                if self._stop.is_set():
                    return
                with self._sock_lock:
                    present = iface in self._sockets
                if present:
                    # Link down means the host is gone; drop its stale record
                    # so it cannot override the next host's probe.
                    carrier = self._carrier_state(iface)
                    if carrier is False:
                        self._clear_interface_records(iface)
                    elif (carrier is None
                          and not os.path.exists(f'/sys/class/net/{iface}')):
                        # Netdev vanished without the capture loop noticing.
                        # Drop the socket so the next pass re-attaches.
                        with self._sock_lock:
                            sock = self._sockets.pop(iface, None)
                        if sock is not None:
                            try:
                                sock.close()
                            except OSError:
                                pass
                        self._clear_interface_records(iface)
                    continue
                try:
                    self._attach_interface(iface)
                except Exception:
                    pass

    @property
    def active_interfaces(self):
        """Gadget interfaces currently bound by an AF_PACKET socket."""
        with self._sock_lock:
            return tuple(self._sockets)

    def start(self) -> bool:
        """Start the observer + hotplug monitor. True once running.

        Gadget netdevs can be absent when the web app boots; the monitor
        retries every 2s, so missing interfaces at startup are not fatal.
        """
        if self._started and self._monitor is not None and self._monitor.is_alive():
            return True
        self._stop.clear()
        self.start_error = None
        try:
            for iface in self.interfaces:
                self._attach_interface(iface)
        except Exception as e:  # pragma: no cover - environment dependent
            self.start_error = str(e)
            self._stop.set()
            return False
        monitor = threading.Thread(target=self._monitor_loop,
                                   name='dhcp-observer-monitor', daemon=True)
        monitor.start()
        self._monitor = monitor
        self._started = True
        if not self.active_interfaces:
            self.start_error = ('no gadget interface available yet; '
                                'waiting for hotplug retry')
        return True

    def stop(self):
        self._stop.set()
        with self._sock_lock:
            socks = list(self._sockets.values())
            self._sockets.clear()
        for sock in socks:
            try:
                sock.close()
            except OSError:
                pass
        monitor = self._monitor
        if (monitor is not None and monitor.is_alive()
                and monitor is not threading.current_thread()):
            monitor.join(timeout=1.0)
        self._monitor = None
        self._started = False


_dhcp_observer = None
_dhcp_observer_lock = threading.Lock()


def get_dhcp_observer() -> DhcpFingerprintObserver:
    """Process-wide singleton DHCP fingerprint observer."""
    global _dhcp_observer
    with _dhcp_observer_lock:
        if _dhcp_observer is None:
            _dhcp_observer = DhcpFingerprintObserver()
        return _dhcp_observer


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
    repo_git = _payload_source_git_info(repo)
    scripts = []
    pins = _load_payload_pins()
    if lib.is_dir():
        for p in sorted(lib.glob('*')):
            if p.is_file() and p.suffix in ('.ducky', '.txt'):
                try:
                    description = _first_comment(p)
                    info = _hak5_compat(p)
                    target_os = _payload_file_target_os(p, 'ragnar', p.name, description)
                    installed, modified = _payload_install_state(p, p.name, '')
                    payload_meta = _payload_metadata_for_file(
                        p, 'ragnar', 'ragnar', p.name, description,
                        rel_key=p.name, root=lib, target_os=target_os,
                        source_commit=repo_git.get('commit', ''))
                    item = {
                        'name': p.name,
                        'description': description,
                        'size': p.stat().st_size,
                        'installed': installed,
                        'installed_modified': modified,
                        'label': p.name,
                        'category': 'ragnar',
                        'rel': p.name,
                        'install_name': p.name,
                        'source': 'ragnar',
                        'source_short': 'RagnarScripts',
                        'source_name': 'RagnarScripts',
                        'trust': 'curated',
                        'extra_files': [],
                        'target_os': target_os,
                        **info,
                        **payload_meta,
                    }
                    scripts.append(_annotate_payload_pin('ragnar', item, pins))
                except Exception as e:
                    logger.error(f"Error reading RagnarScripts payload {p}: {e}")
    return {'available': True, 'repo': str(lib), 'scripts': scripts}



def _install_render_stage(body: str, src_parent: Path, dst_name: str,
                          header: str, meta: Dict, params=None,
                          companions=None) -> Dict:
    """Render parameters, inline companion tokens and stage a companion bundle.

    Returns ``{ok, written, rendered, parameters_used, companions_installed,
    bundle_dir, errors}``. When no params/companions are requested this is a
    no-op that returns ``header + body`` unchanged (preserving legacy installs).
    """
    rendered_body = body
    parameters_used = []
    rendered_flag = False
    if params is not None:
        rr = render_payload_source(body, params, meta)
        if not rr.get('success'):
            return {'ok': False,
                    'error': '; '.join(rr.get('errors') or ['Invalid parameters']),
                    'errors': list(rr.get('errors') or []),
                    'missing': list(rr.get('missing') or []),
                    'parameters': rr.get('parameters') or meta.get('parameters') or []}
        rendered_body = rr.get('rendered') or body
        parameters_used = [p['name'] for p in (rr.get('parameters') or [])]
        rendered_flag = bool(rr.get('changed'))
    specs = meta.get('companion_specs') or []
    if specs:
        rendered_body, _inlined, inline_errors = _apply_inline_companions(
            rendered_body, src_parent, specs)
        if inline_errors:
            return {'ok': False,
                    'error': '; '.join(inline_errors),
                    'errors': inline_errors}
    comp = {'companions_installed': [], 'bundle_dir': '', 'errors': []}
    if companions and specs:
        only = None
        if isinstance(companions, dict):
            only = companions.get('files') or companions.get('names')
        elif isinstance(companions, (list, tuple)):
            only = list(companions)
        if only is not None:
            only = [str(x) for x in only]
        comp = _stage_payload_companions(src_parent, dst_name, specs, only=only)
        if comp.get('errors'):
            return {'ok': False,
                    'error': '; '.join(comp['errors']),
                    'errors': list(comp['errors']),
                    'companions_installed': comp.get('companions_installed', []),
                    'bundle_dir': comp.get('bundle_dir', '')}
    return {
        'ok': True,
        'written': header + rendered_body,
        'rendered': rendered_flag,
        'parameters_used': parameters_used,
        'companions_installed': comp.get('companions_installed', []),
        'bundle_dir': comp.get('bundle_dir', ''),
        'errors': [],
    }


def _unified_diff_limited(installed_text: str, expected_text: str,
                          filename: str, limit: int = 20000) -> str:
    try:
        lines = list(difflib.unified_diff(
            (installed_text or '').splitlines(),
            (expected_text or '').splitlines(),
            fromfile=f'installed/{filename}', tofile=f'library/{filename}',
            lineterm=''))
        out = '\n'.join(lines)
        if len(out) > limit:
            out = out[:limit] + '\n... (diff truncated)'
        return out
    except Exception:
        return ''


def _detail_install_fields(dst_name: str, content: str, header: str,
                           scripts_dir=None):
    root = Path(scripts_dir) if scripts_dir else DEFAULT_SCRIPTS_DIR
    path = root / dst_name
    if not path.is_file():
        return {'installed': False, 'installed_modified': False,
                'installed_content': '', 'installed_diff': '',
                'installed_hash': ''}
    try:
        installed_text = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return {'installed': True, 'installed_modified': False,
                'installed_content': '', 'installed_diff': '',
                'installed_hash': ''}
    expected = header + content
    diff = '' if installed_text == expected else _unified_diff_limited(
        installed_text, expected, dst_name)
    return {
        'installed': True,
        'installed_modified': installed_text != expected,
        'installed_content': installed_text,
        'installed_diff': diff,
        'installed_hash': script_revision(installed_text),
    }



def install_ragnar_script(name: str, params=None, companions=None) -> Dict:
    """Copy a payload from the RagnarScripts repo into the editable folder."""
    base = _safe_script_name(name)
    if not base:
        return {'success': False, 'error': 'Invalid script name'}
    repo = _ragnar_scripts_repo()
    if not repo:
        return {'success': False, 'error': 'RagnarScripts repo not found'}
    lib = repo / RAGNAR_SCRIPTS_SUBDIR
    src = lib / base
    if not src.is_file():
        return {'success': False, 'error': f'Not in RagnarScripts: {base}'}
    try:
        body = src.read_text(encoding='utf-8', errors='replace')
        description = _payload_description(src)
        target_os = _payload_target_os('ragnar', base, description, body)
        git_info = _payload_source_git_info(repo)
        meta = _payload_metadata_for_file(
            src, 'ragnar', 'ragnar', base, description, rel_key=base,
            root=lib, target_os=target_os,
            source_commit=git_info.get('commit', ''))
        prep = _install_render_stage(body, src.parent, base, '', meta,
                                     params=params, companions=companions)
        if not prep.get('ok'):
            return {'success': False, 'error': prep.get('error', 'Install failed'),
                    'errors': prep.get('errors', []),
                    'missing': prep.get('missing', [])}
        DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
        dst = DEFAULT_SCRIPTS_DIR / base
        dst.write_text(prep['written'], encoding='utf-8')
        _record_payload_install(base, 'ragnar', base, meta,
                                script_revision(prep['written']),
                                meta.get('content_hash', ''),
                                parameters=meta.get('parameters'),
                                companions=prep.get('companions_installed', []),
                                rendered=prep.get('rendered', False))
        return {'success': True, 'name': base,
                'rendered': prep.get('rendered', False),
                'parameters_used': prep.get('parameters_used', []),
                'companions_installed': prep.get('companions_installed', []),
                'bundle_dir': prep.get('bundle_dir', ''),
                'content_hash': meta.get('content_hash', '')}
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
    pins = _load_payload_pins()
    try:
        for p in sorted(lib.glob('*')):
            if p.is_file() and p.suffix in ['.ducky', '.txt']:
                description = _first_comment(p)
                info = _hak5_compat(p)
                target_os = _payload_file_target_os(p, 'bundled', p.name, description)
                installed, modified = _payload_install_state(p, p.name, '')
                payload_meta = _payload_metadata_for_file(
                    p, 'bundled', 'bundled', p.name, description,
                    rel_key=p.name, root=lib, target_os=target_os)
                item = {
                    'name': p.name,
                    'description': description,
                    'size': p.stat().st_size,
                    'label': p.name,
                    'category': 'bundled',
                    'rel': p.name,
                    'install_name': p.name,
                    'source': 'bundled',
                    'source_short': 'Bundled',
                    'source_name': 'Bundled with Ragnar',
                    'trust': 'trusted',
                    'extra_files': [],
                    'target_os': target_os,
                    'installed': installed,
                    'installed_modified': modified,
                    **info,
                    **payload_meta,
                }
                out.append(_annotate_payload_pin('bundled', item, pins))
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



def install_payload(name: str, params=None, companions=None) -> Dict:
    """Copy a bundled library payload into the editable scripts folder."""
    base = _safe_script_name(name)
    if not base:
        return {'success': False, 'error': 'Invalid payload name'}
    src = DEFAULT_LIBRARY_DIR / base
    if not src.is_file():
        return {'success': False, 'error': f'Not in library: {base}'}
    try:
        body = src.read_text(encoding='utf-8', errors='replace')
        description = _payload_description(src)
        target_os = _payload_target_os('bundled', base, description, body)
        meta = _payload_metadata_for_file(
            src, 'bundled', 'bundled', base, description, rel_key=base,
            root=DEFAULT_LIBRARY_DIR, target_os=target_os)
        prep = _install_render_stage(body, src.parent, base, '', meta,
                                     params=params, companions=companions)
        if not prep.get('ok'):
            return {'success': False, 'error': prep.get('error', 'Install failed'),
                    'errors': prep.get('errors', []),
                    'missing': prep.get('missing', [])}
        DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
        dst = DEFAULT_SCRIPTS_DIR / base
        dst.write_text(prep['written'], encoding='utf-8')
        _record_payload_install(base, 'bundled', base, meta,
                                script_revision(prep['written']),
                                meta.get('content_hash', ''),
                                parameters=meta.get('parameters'),
                                companions=prep.get('companions_installed', []),
                                rendered=prep.get('rendered', False))
        return {'success': True, 'name': base,
                'rendered': prep.get('rendered', False),
                'parameters_used': prep.get('parameters_used', []),
                'companions_installed': prep.get('companions_installed', []),
                'bundle_dir': prep.get('bundle_dir', ''),
                'content_hash': meta.get('content_hash', '')}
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
    git_info = _payload_source_git_info(root.parent.parent)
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
            rel_key = rel_dir.as_posix()
            dst_name = _hak5_install_name(name_parts)
            target_os = _payload_file_target_os(
                src, category, '/'.join(name_parts), description)
            installed, modified = _payload_install_state(
                src, dst_name,
                f"REM Installed from the Hak5 payload library: {rel_key}\n")
            payload_meta = _payload_metadata_for_file(
                src, 'hak5', category, '/'.join(name_parts), description,
                rel_key=rel_key, root=root, target_os=target_os,
                source_commit=git_info.get('commit', ''))
            payloads.append({
                'category': category,
                'name': parts[-1],
                'label': '/'.join(name_parts),
                'rel': rel_key,
                'description': description,
                'size': src.stat().st_size,
                'extra_files': _payload_extra_files(src.parent),
                'install_name': dst_name,
                'target_os': target_os,
                'installed': installed,
                'installed_modified': modified,
                **info,
                **payload_meta,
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


def _resolve_hak5_payload(rel):
    """Resolve one Hak5 payload path safely, returning metadata or an error."""
    root = hak5_library_dir()
    if not root:
        return {'error': 'Hak5 library not found'}
    if not isinstance(rel, str):
        return {'error': 'Invalid payload path'}
    try:
        src = (root / rel / 'payload.txt').resolve()
    except Exception:
        return {'error': 'Invalid payload path'}
    if root != src and root not in src.parents:
        return {'error': 'Invalid payload path'}
    if not src.is_file():
        return {'error': f'Not in Hak5 library: {rel}'}
    try:
        rel_dir = src.parent.relative_to(root)
    except ValueError:
        return {'error': 'Invalid payload path'}
    parts = rel_dir.parts
    if len(parts) < 2:
        return {'error': 'Invalid payload name'}
    rel_key = rel_dir.as_posix()
    name_parts = parts[1:]
    dst_name = _hak5_install_name(name_parts)
    if not dst_name:
        return {'error': 'Invalid payload name'}
    return {
        'src': src,
        'root': root,
        'rel_key': rel_key,
        'category': parts[0],
        'label': '/'.join(name_parts),
        'name': parts[-1],
        'name_parts': name_parts,
        'dst_name': dst_name,
        'extra_files': _payload_extra_files(src.parent),
        'header': (f"REM Installed from the Hak5 payload library: "
                   f"{rel_key}\n"),
    }



def install_hak5_payload(rel: str, params=None, companions=None) -> Dict:
    """Copy ``<category>/<PayloadName>[/<variant>]/payload.txt`` into the folder.

    The copy is prefixed ``hak5_`` and gains one REM line naming where it came
    from. Optional ``params`` renders parameterised payloads and ``companions``
    (truthy / list of names) stages companion files under
    ``files/rubber-ducky/<script-stem>_files/``. Without either option the
    installed file is exactly header + source, as before.
    """
    res = _resolve_hak5_payload(rel)
    if res.get('error'):
        return {'success': False, 'error': res['error']}
    src = res['src']
    dst_name = res['dst_name']
    try:
        body = src.read_text(encoding='utf-8', errors='replace')
        description = _payload_description(src)
        target_os = _payload_target_os(
            res['category'], res['label'], description, body)
        git_info = _payload_source_git_info(res['root'].parent.parent)
        meta = _payload_metadata_for_file(
            src, 'hak5', res['category'], res['label'], description,
            rel_key=res['rel_key'], root=res['root'], target_os=target_os,
            source_commit=git_info.get('commit', ''))
        prep = _install_render_stage(body, src.parent, dst_name, res['header'],
                                     meta, params=params, companions=companions)
        if not prep.get('ok'):
            return {'success': False, 'error': prep.get('error', 'Install failed'),
                    'errors': prep.get('errors', []),
                    'missing': prep.get('missing', []),
                    'parameters': prep.get('parameters')}
        DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
        (DEFAULT_SCRIPTS_DIR / dst_name).write_text(
            prep['written'], encoding='utf-8')
        compat = (_hak5_compat(src)['compat'] if prep['written'] == res['header'] + body
                  else _compat_for_text(prep['written'])['compat'])
        _record_payload_install(dst_name, 'hak5', res['rel_key'], meta,
                                script_revision(prep['written']),
                                meta.get('content_hash', ''),
                                parameters=meta.get('parameters'),
                                companions=prep.get('companions_installed', []),
                                rendered=prep.get('rendered', False))
        return {'success': True, 'name': dst_name, 'compat': compat,
                'rendered': prep.get('rendered', False),
                'parameters_used': prep.get('parameters_used', []),
                'companions_installed': prep.get('companions_installed', []),
                'bundle_dir': prep.get('bundle_dir', ''),
                'content_hash': meta.get('content_hash', '')}
    except Exception as e:
        logger.error(f"Error installing Hak5 payload {rel}: {e}")
        return {'success': False, 'error': str(e)}


# ---------------------------------------------------------------------------
# Structured payload metadata, MITRE ATT&CK / risk inference, parameterised
# rendering and companion bundles.
#
# Metadata comes from (in order) a ``payload.json`` sidecar beside payload.txt
# (or ``<name>.payload.json`` beside a flat file), a ``payload-index.json`` at
# the scanned library root, then static heuristics over the script text. Every
# payload gets a content hash, target OS tags, MITRE tactics/techniques, risk
# flags/level, parameter schema and companion-file specs, so the UI can filter
# and warn without re-reading the script on the client.
# ---------------------------------------------------------------------------

PAYLOAD_METADATA_MAX_BYTES = 65536
PAYLOAD_COMPANION_MAX_BYTES = 2 * 1024 * 1024
PAYLOAD_COMPANION_MAX_FILES = 25
PAYLOAD_PARAM_MAX_LEN = 512

PAYLOAD_SOURCES_REGISTRY_FILE = (
    Path(__file__).resolve().parent.parent / 'config' / 'payload_sources.json')
ENGAGEMENT_PROFILE_FILE = (
    Path(__file__).resolve().parent.parent / 'data' / 'ducky_engagement.json')
PAYLOAD_PINS_FILE = (
    Path(__file__).resolve().parent.parent / 'data' / 'ducky_payload_pins.json')
PAYLOAD_INSTALLS_FILE = (
    Path(__file__).resolve().parent.parent / 'data' / 'ducky_payload_installs.json')

PAYLOAD_TRUST_LEVELS = ('trusted', 'curated', 'community', 'untrusted')
PAYLOAD_SOURCE_LAYOUTS = ('hak5', 'flat', 'payload_dirs')
PAYLOAD_RISK_LEVELS = ('low', 'medium', 'high')

_payload_index_cache: Dict[str, Tuple[float, Dict]] = {}


def _runtime_path(env_var: str, default: Path) -> Path:
    raw = os.environ.get(env_var)
    if raw and str(raw).strip():
        return Path(raw).expanduser()
    return default


def payload_sources_registry_path() -> Path:
    return _runtime_path('RAGNAR_PAYLOAD_SOURCES_FILE',
                         PAYLOAD_SOURCES_REGISTRY_FILE)


def engagement_profile_path() -> Path:
    return _runtime_path('RAGNAR_ENGAGEMENT_FILE', ENGAGEMENT_PROFILE_FILE)


def payload_pins_path() -> Path:
    return _runtime_path('RAGNAR_PAYLOAD_PINS_FILE', PAYLOAD_PINS_FILE)


def payload_installs_path() -> Path:
    return _runtime_path('RAGNAR_PAYLOAD_INSTALLS_FILE', PAYLOAD_INSTALLS_FILE)


def _read_json_file(path, max_bytes: Optional[int] = None):
    try:
        p = Path(path)
        if not p.is_file():
            return None
        if max_bytes is not None and p.stat().st_size > max_bytes:
            return None
        return json.loads(p.read_text(encoding='utf-8'))
    except Exception as e:
        logger.debug(f"Could not read JSON {path}: {e}")
        return None


def _write_json_file(path, data) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(p, json.dumps(data, indent=2) + '\n')


def _payload_index_metadata(root, rel_key: str) -> Dict:
    """Look up ``rel_key`` in a generated ``payload-index.json`` at the root."""
    if not root or not rel_key:
        return {}
    root = Path(root)
    for idx_name in ('payload-index.json', '.ragnar-payload-index.json'):
        idx_path = root / idx_name
        try:
            st = idx_path.stat()
        except OSError:
            continue
        cached = _payload_index_cache.get(str(idx_path))
        if not cached or cached[0] != st.st_mtime:
            raw = _read_json_file(idx_path, PAYLOAD_METADATA_MAX_BYTES * 8)
            if isinstance(raw, dict) and isinstance(raw.get('payloads'), dict):
                raw = raw['payloads']
            cached = (st.st_mtime, raw if isinstance(raw, dict) else {})
            _payload_index_cache[str(idx_path)] = cached
        data = cached[1]
        for candidate in (rel_key, Path(rel_key).with_suffix('').as_posix(),
                          Path(rel_key).name):
            ent = data.get(candidate)
            if isinstance(ent, dict):
                return ent
    return {}


def _payload_sidecar_metadata(src: Path, rel_key: str = '', root=None):
    """Return (raw metadata dict, source tag) from a sidecar or index."""
    src = Path(src)
    candidates = [src.parent / 'payload.json']
    if src.name != 'payload.txt':
        candidates.append(src.with_suffix('.payload.json'))
        candidates.append(Path(str(src) + '.json'))
    for candidate in candidates:
        if candidate.is_file():
            data = _read_json_file(candidate, PAYLOAD_METADATA_MAX_BYTES)
            if isinstance(data, dict):
                return data, 'sidecar'
    if root is not None and rel_key:
        data = _payload_index_metadata(root, rel_key)
        if data:
            return data, 'index'
    return {}, ''


_PAYLOAD_MITRE_RULES = (
    ('Execution', 'T1059.001', 'PowerShell',
     r'powershell(?:\.exe)?\b|\bpwsh\b|invoke-expression|\biex\b|'
     r'downloadstring|frombase64string|-[ed]nc(?:odedcommand)?\b|'
     r'net\.sockets\.tcpclient'),
    ('Execution', 'T1059.003', 'Windows Command Shell',
     r'\bcmd(?:\.exe)?\b|%comspec%'),
    ('Execution', 'T1059.004', 'Unix Shell',
     r'/bin/(?:ba|z)?sh\b|\bbash\s+-[ic]|\bsh\s+-c\b|\bzsh\b|'
     r'\bosascript\b|\bgnome-terminal\b|\bxfce4?-terminal\b'),
    ('Execution', 'T1047', 'Windows Management Instrumentation',
     r'\bwmic\b|invoke-wmimethod|win32_process'),
    ('Execution', 'T1053.005', 'Scheduled Task',
     r'\bschtasks\b|register-scheduledtask|schtasks\.exe'),
    ('Persistence', 'T1547.001', 'Registry Run Keys / Startup Folder',
     r'currentversion\\run|startup folder|shell:startup|'
     r'launchctl\s+load|crontab|systemctl\s+enable'),
    ('Credential Access', 'T1003', 'OS Credential Dumping',
     r'mimikatz|sekurlsa|lsass|sam\.hiv|ntds\.dit|hashdump|'
     r'procdump.*lsass|netsh\s+wlan\s+export\s+profile.*key=clear'),
    ('Credential Access', 'T1056.001', 'Keylogging',
     r'keylog|keystroke.{0,20}log|getasync keystate'),
    ('Credential Access', 'T1555', 'Credentials from Password Stores',
     r'logins\.json|login data|cookies\.sqlite|key4\.db|'
     r'vaultcmd|credential manager|get-storedcredential'),
    ('Command and Control', 'T1071', 'Application Layer Protocol',
     r'https?://[^\s]+|invoke-webrequest|\biwr\b|downloadstring|'
     r'\bcurl\s|\bwget\s|\bbitsadmin\b|\bftp\s|\bnet\s+use\b'),
    ('Command and Control', 'T1105', 'Ingress Tool Transfer',
     r'certutil\s+-urlcache|bitsadmin|\biwr\s|invoke-webrequest|'
     r'\bwget\s|\bcurl\s.*\s-o\b|downloadfile'),
    ('Exfiltration', 'T1041', 'Exfiltration Over C2 Channel',
     r'exfil|upload|post\s+https?://|\bnc\s+.*-e\b|\bncat\b|netcat|'
     r'\bscp\s|\bpython\d?\s+-c.*socket'),
    ('Discovery', 'T1082', 'System Information Discovery',
     r'systeminfo|uname\s+-a|sw_vers|\bver\b|hostname|get-computerinfo'),
    ('Discovery', 'T1087', 'Account Discovery',
     r'net\s+user|whoami|/etc/passwd|dscl\s+\.\s+-list|'
     r'get-localuser|net\s+localgroup'),
    ('Discovery', 'T1018', 'Remote System Discovery',
     r'arp\s+-a|net\s+view|nltest|ipconfig|ifconfig\s+-a|ip\s+addr'),
    ('Discovery', 'T1046', 'Network Service Discovery',
     r'\bnmap\b|\bnetstat\b|\bss\s+-'),
    ('Discovery', 'T1083', 'File and Directory Discovery',
     r'\bdir\b|\bls\s+-la\b|\bfind\s+/\b|get-childitem'),
    ('Defense Evasion', 'T1562.001', 'Disable or Modify Tools',
     r'disable.{0,30}(?:defender|firewall|antivirus)|'
     r'set-netfirewallprofile|netsh\s+advfirewall\s+set|'
     r'set-mppreference|ufw\s+disable|stop\s+firewalld|auditpol|'
     r'add-mppreference\s+-exclusion'),
    ('Defense Evasion', 'T1070', 'Indicator Removal',
     r'wevtutil\s+cl|clear-eventlog|rm\s+-rf\s+.*log|del\s+.*log'),
    ('Defense Evasion', 'T1027', 'Obfuscated Files or Information',
     r'frombase64string|-enc(?:odedcommand)?\b|-[eE]\s+[A-Za-z0-9+/=]{20,}'),
    ('Privilege Escalation', 'T1548', 'Abuse Elevation Control Mechanism',
     r'\bsudo\b|\brunas\b|bypassuac|useraccountcontrol|'
     r'runas\s+/user:administrator'),
    ('Impact', 'T1485', 'Data Destruction',
     r'rm\s+-rf\s+/(?:\s|$|\*)|\bformat\s+[a-z]:|\bdiskpart\b|'
     r'\bdel\s+/[sfq]|\bvssadmin\s+delete|\bbcdedit\b|\bmkfs\.|'
     r'\bdd\s+if=.*of=/dev/'),
    ('Impact', 'T1489', 'Service Stop',
     r'net\s+stop|sc\s+stop|systemctl\s+stop|killall|taskkill\s+/f'),
)

_PAYLOAD_TECHNIQUE_REASONS = {
    'T1059.001': 'Runs PowerShell commands (T1059.001)',
    'T1059.003': 'Runs cmd.exe commands (T1059.003)',
    'T1059.004': 'Runs shell/terminal commands (T1059.004)',
    'T1047': 'Uses WMI execution (T1047)',
    'T1053.005': 'Creates scheduled tasks (T1053.005)',
    'T1547.001': 'Persistence via startup/registry/cron (T1547.001)',
    'T1003': 'Credential dumping / saved-secret theft (T1003)',
    'T1056.001': 'Keystroke capture indicators (T1056.001)',
    'T1555': 'Reads browser or OS credential stores (T1555)',
    'T1071': 'Network command-and-control traffic (T1071)',
    'T1105': 'Downloads a remote file/tool (T1105)',
    'T1041': 'Network exfiltration indicators (T1041)',
    'T1562.001': 'Disables or weakens security controls (T1562.001)',
    'T1070': 'Clears logs or removes evidence (T1070)',
    'T1027': 'Obfuscated / encoded commands (T1027)',
    'T1548': 'Privilege escalation / elevation abuse (T1548)',
    'T1485': 'Destructive wipe/format/delete commands (T1485)',
    'T1489': 'Stops services or processes (T1489)',
}

_PAYLOAD_RISK_PATTERNS = {
    'destructive': (
        r'rm\s+-rf\s+/(?:\s|$|\*)', r'\bformat\s+[a-z]:', r'\bdiskpart\b',
        r'\bdel\s+/[sfq]', r'\bvssadmin\s+delete', r'\bbcdedit\b',
        r'\bmkfs\.', r'\bdd\s+if=.*of=/dev/', r'\bwipefs\b',
        r'cipher\s+/w', r'shred\s+',
    ),
    'credential_access': (
        r'mimikatz', r'sekurlsa', r'\blsass\b', r'sam\.hiv', r'ntds\.dit',
        r'hashdump', r'keylog', r'logins\.json', r'login data',
        r'cookies\.sqlite', r'key4\.db', r'vaultcmd', r'get-storedcredential',
        r'key=clear', r'wifi.*pass(?:word|phrase)', r'password',
        r'/etc/shadow', r'credential',
    ),
    'exfiltration': (
        r'\bexfil', r'upload', r'post\s+https?://', r'webhook',
        r'discord(?:app)?\.com/api/webhooks', r'curl\s+.*(?:-F|-d|--data)',
        r'invoke-restmethod.*-method\s+post', r'\bscp\s',
    ),
    'remote_access': (
        r'\bnc\s+.*-[ce]\b', r'\bncat\b.*-[ce]', r'netcat.*-[ce]',
        r'bash\s+-i', r'/dev/tcp/', r'socat\s+.*exec',
        r'new-object\s+net\.sockets\.tcpclient', r'tcpclient\(',
        r'msfvenom', r'meterpreter', r'reverse\s+shell',
        r'python\d?\s+-c.*socket',
    ),
    'network': (
        r'https?://', r'\bcurl\s', r'\bwget\s', r'\bnc\s', r'\bncat\b',
        r'netcat', r'\bssh\s', r'\bscp\s', r'\bftp\s', r'\bping\s',
        r'invoke-webrequest', r'\biwr\b', r'net\.sockets', r'net\s+use',
        r'bitsadmin', r'certutil\s+-urlcache', r'\bnmap\b', r'netstat',
        r'wlan\s+export', r'smb|\\\\[a-z0-9]',
    ),
    'privileged': (
        r'\bsudo\b', r'\brunas\b', r'administrator', r'bypassuac',
        r'runas\s+/user', r'hklm:', r'net\s+localgroup\s+administrators',
        r'\bsetuid\b', r'permission\s+denied.*root',
    ),
    'persistence': (
        r'schtasks', r'register-scheduledtask', r'currentversion\\run',
        r'shell:startup', r'startup folder', r'crontab', r'systemctl\s+enable',
        r'launchctl\s+load', r'\bat\s+\d', r'reg\s+add',
    ),
    'evasion': (
        r'disable.{0,30}(?:defender|firewall|antivirus)',
        r'set-netfirewallprofile', r'set-mppreference', r'ufw\s+disable',
        r'stop\s+firewalld', r'auditpol', r'-windowstyle\s+hidden',
        r'\s-w\s+hidden\b', r'-nop\b', r'-noprofile',
        r'frombase64string', r'-enc(?:odedcommand)?\b', r'wevtutil\s+cl',
        r'clear-eventlog', r'vssadmin', r'bypass',
    ),
    'disk': (
        r'>\s*[~%$/\w]', r'out-file', r'set-content', r'add-content',
        r'\bcopy\s', r'\bmove\s', r'\bdel\s', r'\brm\s', r'\bmkdir\b',
        r'\bcp\s', r'\bmv\s', r'\bfind\s+/\s', r'export\s+profile',
        r'\btee\s', r'>>', r'\bwrite\b',
    ),
    'noisy': (
        r'\bgui\s+r\b', r'ctrl\s+alt\s+t', r'\bgui\s+space\b',
        r'\bnotepad\b', r'\bexplorer\b', r'\bxdg-open\b', r'\bstart\s+',
        r'\bopen\s+-a\b', r'gnome-terminal', r'xfce4?-terminal',
    ),
}

_PAYLOAD_RISK_REASONS = {
    'destructive': 'Destructive commands (wipe/format/delete system data)',
    'credential_access': 'Credential access / password theft indicators',
    'exfiltration': 'Data exfiltration indicators',
    'remote_access': 'Reverse shell / remote-control behaviour',
    'network': 'Network activity or remote downloads',
    'privileged': 'Runs commands with elevated privileges (sudo/runas/UAC)',
    'persistence': 'Persistence indicators (startup/tasks/cron)',
    'evasion': 'Stealth, obfuscation or security-tool tampering',
    'disk': 'Writes or deletes files on disk',
    'noisy': 'Opens visible windows or terminal UIs on the host',
}

_PAYLOAD_HIGH_RISK_FLAGS = {
    'destructive', 'credential_access', 'exfiltration', 'remote_access'}

_KNOWN_PLACEHOLDERS = {
    'LHOST': {
        'label': 'Listener host / IP', 'type': 'host', 'required': True,
        'default': '', 'help': 'IP or hostname the target connects back to',
    },
    'LPORT': {
        'label': 'Listener port', 'type': 'port', 'required': True,
        'default': '4444', 'help': 'TCP port (1-65535)',
    },
    'DOMAIN': {
        'label': 'Domain', 'type': 'hostname', 'required': True,
        'default': '', 'help': 'Target domain name',
    },
    'PAYLOAD_URL': {
        'label': 'Payload URL', 'type': 'url', 'required': True,
        'default': '', 'help': 'http(s) URL of the file to download',
    },
    'FILENAME': {
        'label': 'Filename', 'type': 'filename', 'required': True,
        'default': '', 'help': 'Filename written on the target (no path)',
    },
}


def _dedupe(items):
    out = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _infer_payload_risk_and_mitre(content: str, description: str = '') -> Dict:
    """Static heuristic pass: risk flags/level and MITRE ATT&CK mappings."""
    text = (content or '') + '\n' + (description or '')
    techniques = []
    tactics = []
    for tactic, tid, tname, pattern in _PAYLOAD_MITRE_RULES:
        try:
            if re.search(pattern, text, re.IGNORECASE):
                tactics.append(tactic)
                techniques.append({'id': tid, 'name': tname})
        except re.error:
            continue
    flags = []
    for flag, patterns in _PAYLOAD_RISK_PATTERNS.items():
        for pattern in patterns:
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    flags.append(flag)
                    break
            except re.error:
                continue
    if 'destructive' in flags:
        flags.append('disk')
    if any(f in flags for f in ('network', 'exfiltration', 'remote_access')):
        flags.append('network')
    flags = _dedupe(flags)
    reasons = []
    for flag in flags:
        reason = _PAYLOAD_RISK_REASONS.get(flag)
        if reason:
            reasons.append(reason)
    for tech in techniques:
        reason = _PAYLOAD_TECHNIQUE_REASONS.get(tech['id'])
        if reason:
            reasons.append(reason)
    technique_ids = {t['id'] for t in techniques}
    high = bool(set(flags) & _PAYLOAD_HIGH_RISK_FLAGS) or bool(
        technique_ids & {'T1003', 'T1485', 'T1562.001', 'T1041'})
    if high:
        level = 'high'
    elif flags:
        level = 'medium'
    elif techniques:
        level = 'low'
    else:
        level = 'low'
    return {
        'level': level,
        'flags': flags,
        'reasons': _dedupe(reasons),
        'tactics': _dedupe(tactics),
        'techniques': techniques,
    }


def _safe_companion_rel(path_value) -> Optional[str]:
    """Validate a companion path relative to the payload directory."""
    if not isinstance(path_value, str):
        return None
    raw = path_value.strip().replace('\\', '/')
    if not raw or raw.startswith('/') or raw.startswith('~'):
        return None
    parts = [p for p in raw.split('/') if p not in ('', '.')]
    if not parts or any(p == '..' for p in parts):
        return None
    return '/'.join(parts)


def _normalize_companion_specs(raw, extra_files=None) -> List[Dict]:
    specs = []
    seen = set()
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                item = {'file': item}
            if not isinstance(item, dict):
                continue
            rel = item.get('path') or item.get('file') or item.get('name')
            rel = _safe_companion_rel(rel)
            if not rel or rel in seen:
                continue
            seen.add(rel)
            fname = rel.split('/')[-1]
            install_as = _safe_companion_rel(item.get('install_as'))
            name = install_as.split('/')[-1] if install_as else fname
            if not name or name in ('.', '..'):
                name = fname
            specs.append({
                'path': rel,
                'file': fname,
                'name': name,
                'install_as': name,
                'inline': bool(item.get('inline')),
                'description': str(item.get('description') or ''),
            })
    if not specs and extra_files:
        for fname in extra_files:
            rel = _safe_companion_rel(fname)
            if not rel or rel in seen:
                continue
            seen.add(rel)
            base = rel.split('/')[-1]
            specs.append({
                'path': rel, 'file': base, 'name': base,
                'install_as': base, 'inline': False, 'description': '',
            })
    return specs


def _normalize_mitre_technique(item):
    if isinstance(item, dict):
        tid = str(item.get('id') or item.get('technique_id')
                  or item.get('technique') or '').strip()
        tname = str(item.get('name') or item.get('title') or '').strip()
        return {'id': tid, 'name': tname} if tid else None
    if isinstance(item, str) and item.strip():
        m = re.match(r'^(T\d{4}(?:\.\d{3})?)\s*[-—:]?\s*(.*)$',
                     item.strip(), re.IGNORECASE)
        if m:
            return {'id': m.group(1).upper(), 'name': m.group(2).strip()}
        return {'id': item.strip().upper(), 'name': ''}
    return None


def _payload_parameter_schema(content: str, metadata=None) -> List[Dict]:
    """Merge metadata parameter schema with placeholders found in the script."""
    metadata = metadata if isinstance(metadata, dict) else {}
    explicit_order = []
    explicit = {}
    raw_params = metadata.get('parameters')
    if isinstance(raw_params, dict):
        raw_params = [dict(v, name=k) if isinstance(v, dict) else {'name': k, 'default': v}
                      for k, v in raw_params.items()]
    if isinstance(raw_params, list):
        for item in raw_params:
            if isinstance(item, str):
                item = {'name': item}
            if not isinstance(item, dict):
                continue
            name = str(item.get('name') or item.get('key')
                       or item.get('token') or '').strip()
            if not name:
                continue
            name = re.sub(r'[^A-Za-z0-9_]+', '_', name).strip('_').upper()
            if not name or not re.match(r'^[A-Z_][A-Z0-9_]*$', name):
                continue
            entry = dict(item)
            entry['name'] = name
            if name not in explicit:
                explicit_order.append(name)
            explicit[name] = entry

    possible = {}
    text = content or ''
    # {{NAME}} and ${NAME} are unambiguous placeholders anywhere in the script.
    token_order = []
    for pat in (r'\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}',
                r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}'):
        for m in re.finditer(pat, text):
            tok = m.group(1).upper()
            if tok not in token_order:
                token_order.append(tok)
    # Bare $NAME only for known placeholders or explicit metadata parameters,
    # and never on a VAR/assignment line where $NAME is a DuckyScript variable.
    allowed_bare = set(_KNOWN_PLACEHOLDERS) | set(explicit)
    for line in text.splitlines():
        stripped = line.strip()
        decl = re.match(r'^(?:VAR\s+)?\$([A-Za-z_][A-Za-z0-9_]*)\b', stripped)
        for m in re.finditer(r'\$([A-Za-z_][A-Za-z0-9_]*)', line):
            tok = m.group(1).upper()
            if decl and decl.group(1).upper() == tok:
                continue
            if tok in allowed_bare and tok not in token_order:
                token_order.append(tok)

    def mk_spec(name, base=None):
        spec = {
            'name': name, 'label': name.replace('_', ' ').title(),
            'type': 'text', 'required': True, 'default': '',
            'pattern': '', 'help': '', 'options': None,
        }
        if base:
            spec.update(base)
        entry = explicit.get(name)
        if entry:
            for key in ('label', 'default', 'required', 'type', 'pattern',
                        'help', 'options', 'placeholder'):
                if key in entry and entry[key] is not None:
                    spec[key] = entry[key]
            if spec.get('default') is None:
                spec['default'] = ''
            spec['default'] = str(spec['default'])
            if 'required' not in entry:
                spec['required'] = spec['default'] == ''
        elif name not in _KNOWN_PLACEHOLDERS:
            spec['help'] = 'Value substituted for {{' + name + '}} / $' + name
        # drop aliases / unknown fields, keep JSON-friendly values
        out = {k: spec.get(k) for k in (
            'name', 'label', 'type', 'required', 'default', 'pattern',
            'help')}
        if isinstance(spec.get('options'), list):
            out['options'] = [str(o) for o in spec['options']]
        if spec.get('placeholder'):
            out['placeholder'] = str(spec['placeholder'])
        return out

    schema = []
    seen = set()
    for name in explicit_order + token_order:
        if name in seen:
            continue
        seen.add(name)
        schema.append(mk_spec(name, _KNOWN_PLACEHOLDERS.get(name)))
    return schema


def _validate_payload_param(spec: Dict, raw_value) -> Tuple[str, str]:
    """Return (clean value, error message or '')."""
    name = spec.get('name') or 'value'
    value = '' if raw_value is None else str(raw_value)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return '', f'{name}: control characters/newlines are not allowed'
    value = value.strip()
    if value == '':
        if spec.get('required') and not spec.get('default'):
            return '', f'{name}: required parameter is missing'
        value = str(spec.get('default') or '')
        if value == '' and not spec.get('required'):
            return '', ''
        if value == '':
            return '', f'{name}: required parameter is missing'
    if len(value) > PAYLOAD_PARAM_MAX_LEN:
        return '', f'{name}: exceeds {PAYLOAD_PARAM_MAX_LEN} characters'
    options = spec.get('options')
    if isinstance(options, list) and options and value not in [str(o) for o in options]:
        return '', f'{name}: must be one of {", ".join(str(o) for o in options)}'
    kind = str(spec.get('type') or 'text').lower()
    if kind == 'port':
        try:
            port = int(value)
        except ValueError:
            return '', f'{name}: must be a TCP port number (1-65535)'
        if port < 1 or port > 65535:
            return '', f'{name}: port must be between 1 and 65535'
        value = str(port)
    elif kind in ('host', 'hostname', 'domain'):
        if not re.match(r'^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?$', value):
            return '', f'{name}: enter a hostname or IP address (no spaces/paths)'
        if '..' in value:
            return '', f'{name}: invalid host value'
    elif kind == 'url':
        if len(value) > 2048 or not re.match(r'^https?://[^\s]+$', value, re.IGNORECASE):
            return '', f'{name}: must be an http:// or https:// URL'
    elif kind == 'filename':
        if (len(value) > 128 or not re.match(r'^[A-Za-z0-9._-]+$', value)
                or value in ('.', '..')):
            return '', f'{name}: use a plain filename (letters, digits, . _ -)'
    elif kind == 'int':
        if not re.match(r'^-?\d+$', value):
            return '', f'{name}: must be an integer'
    pattern = spec.get('pattern')
    if pattern:
        try:
            if not re.fullmatch(str(pattern), value):
                return '', f'{name}: does not match the required pattern'
        except re.error:
            pass
    return value, ''


def _substitute_payload_tokens(source: str, values: Dict[str, str],
                               schema: List[Dict]) -> str:
    names = [s['name'] for s in schema if s['name'] in values]
    if not names:
        return source
    out_lines = []
    for line in source.splitlines(keepends=True):
        decl = re.match(r'^\s*(?:VAR\s+)?\$([A-Za-z_][A-Za-z0-9_]*)\b', line)
        declared = decl.group(1).upper() if decl else ''
        for name in names:
            val = values.get(name, '')
            line = re.sub(r'\{\{\s*' + re.escape(name) + r'\s*\}\}',
                          lambda _m, v=val: v, line, flags=re.IGNORECASE)
            line = re.sub(r'\$\{\s*' + re.escape(name) + r'\s*\}',
                          lambda _m, v=val: v, line, flags=re.IGNORECASE)
            if declared != name:
                line = re.sub(
                    r'(?<![A-Za-z0-9_$])\$' + re.escape(name) + r'\b',
                    lambda _m, v=val: v, line)
        out_lines.append(line)
    return ''.join(out_lines)


def render_payload_source(source, values=None, metadata=None) -> Dict:
    """Validate parameter values and render a DuckyScript template."""
    if not isinstance(source, str):
        return {'success': False, 'errors': ['Source must be text.'],
                'missing': [], 'parameters': [], 'rendered': None}
    schema = _payload_parameter_schema(source, metadata)
    values = values if isinstance(values, dict) else {}
    by_upper = {str(k).upper(): v for k, v in values.items()}
    resolved = {}
    errors = []
    missing = []
    for spec in schema:
        name = spec['name']
        supplied = by_upper.get(name)
        if supplied is None or (isinstance(supplied, str) and supplied.strip() == ''):
            supplied = spec.get('default', '')
        value, err = _validate_payload_param(spec, supplied)
        if err:
            errors.append(err)
            if 'required' in err or 'missing' in err:
                missing.append(name)
        else:
            resolved[name] = value
    if errors:
        return {'success': False, 'errors': errors, 'missing': missing,
                'parameters': schema, 'rendered': None, 'values': resolved}
    rendered = _substitute_payload_tokens(source, resolved, schema)
    return {
        'success': True, 'errors': [], 'missing': [],
        'parameters': schema, 'values': resolved, 'rendered': rendered,
        'changed': rendered != source,
    }


def _normalize_payload_metadata(raw, content: str = '', description: str = '',
                                target_os=None, base_commit: str = '',
                                metadata_source: str = '') -> Dict:
    """Combine explicit metadata with static heuristics into one shape."""
    raw = raw if isinstance(raw, dict) else {}
    content = content or ''
    heur = _infer_payload_risk_and_mitre(content, description)
    flags = list(heur['flags'])
    reasons = list(heur['reasons'])
    techniques = list(heur['techniques'])
    tactics = list(heur['tactics'])

    risk_raw = raw.get('risk') if isinstance(raw.get('risk'), dict) else {}
    explicit_flags = risk_raw.get('flags') or raw.get('risk_flags') or []
    if isinstance(explicit_flags, str):
        explicit_flags = [f.strip() for f in explicit_flags.split(',') if f.strip()]
    for flag in explicit_flags:
        if isinstance(flag, str) and flag.strip():
            flag = flag.strip().lower()
            flags.append(flag)
    for reason in (risk_raw.get('reasons') or raw.get('risk_reasons') or []):
        if isinstance(reason, str) and reason.strip():
            reasons.append(reason.strip())

    bool_flags = {}
    for key in ('privileged', 'network', 'disk', 'destructive', 'noisy'):
        val = raw.get(key)
        if isinstance(val, bool):
            bool_flags[key] = val
            if val:
                flags.append(key)
        else:
            bool_flags[key] = key in flags
    if 'destructive' in flags:
        if raw.get('disk') is not True:
            bool_flags['disk'] = True
        flags.append('disk')
    if any(f in flags for f in ('network', 'exfiltration', 'remote_access')):
        if raw.get('network') is not True:
            bool_flags['network'] = True
        flags.append('network')
    if bool_flags.get('destructive'):
        flags.append('destructive')
    if bool_flags.get('privileged'):
        flags.append('privileged')
    if bool_flags.get('noisy'):
        flags.append('noisy')
    flags = _dedupe([str(f).lower() for f in flags if f])
    for key in ('privileged', 'network', 'disk', 'destructive', 'noisy'):
        bool_flags[key] = key in flags

    mitre_raw = raw.get('mitre') if isinstance(raw.get('mitre'), dict) else {}
    raw_tactics = mitre_raw.get('tactics') or raw.get('mitre_tactics') \
        or raw.get('tactics') or []
    if isinstance(raw_tactics, str):
        raw_tactics = [t.strip() for t in raw_tactics.split(',') if t.strip()]
    for tactic in raw_tactics:
        if isinstance(tactic, str) and tactic.strip():
            tactics.append(tactic.strip())
    raw_techs = mitre_raw.get('techniques') or raw.get('mitre_techniques') \
        or raw.get('techniques') or []
    if isinstance(raw_techs, (str, dict)):
        raw_techs = [raw_techs]
    for item in raw_techs:
        tech = _normalize_mitre_technique(item)
        if tech:
            techniques.append(tech)
    # keep first occurrence per technique id (preserve order)
    deduped = []
    seen_ids = set()
    for tech in techniques:
        tid = str(tech.get('id') or '').upper()
        key = tid or str(tech.get('name') or '')
        if not key or key in seen_ids:
            continue
        seen_ids.add(key)
        deduped.append({'id': tid, 'name': str(tech.get('name') or '')})
    techniques = deduped

    explicit_level = str(risk_raw.get('level') or raw.get('risk_level')
                         or raw.get('level') or '').strip().lower()
    if explicit_level in PAYLOAD_RISK_LEVELS:
        level = explicit_level
    else:
        level = heur['level']
        if flags and level == 'low':
            level = 'medium'
        if set(flags) & _PAYLOAD_HIGH_RISK_FLAGS:
            level = 'high'
    if not reasons and level == 'high':
        reasons.append('High-risk behaviour detected by static analysis')
    reasons = _dedupe(reasons)

    if target_os is None:
        raw_os = raw.get('target_os')
        if isinstance(raw_os, str):
            raw_os = [raw_os]
        if isinstance(raw_os, list) and raw_os:
            target_os = [str(o).strip().lower() for o in raw_os
                         if str(o).strip().lower() in _PAYLOAD_OS_ORDER]
        else:
            target_os = _payload_target_os(
                raw.get('category', ''), raw.get('label', '') or raw.get('title', ''),
                description, content)
    elif not target_os:
        raw_os = raw.get('target_os')
        if isinstance(raw_os, str):
            raw_os = [raw_os]
        if isinstance(raw_os, list) and raw_os:
            target_os = [str(o).strip().lower() for o in raw_os
                         if str(o).strip().lower() in _PAYLOAD_OS_ORDER]
    target_os = list(target_os) if isinstance(target_os, (list, tuple)) else []

    parameters = _payload_parameter_schema(content, raw)
    extra_files = raw.get('extra_files') if isinstance(raw.get('extra_files'), list) else []
    companions = _normalize_companion_specs(raw.get('companions'),
                                             extra_files or None)
    tags = raw.get('tags')
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(',') if t.strip()]
    if not isinstance(tags, list):
        tags = []
    tags = [str(t).strip() for t in tags if str(t).strip()]

    def s(key, default=''):
        val = raw.get(key)
        return str(val).strip() if val is not None and str(val).strip() else default

    return {
        'title': s('title'),
        'description': s('description', description or ''),
        'author': s('author'),
        'license': s('license'),
        'commit': s('commit', base_commit or ''),
        'source_url': s('source_url'),
        'category': s('category'),
        'tags': tags,
        'notes': s('notes'),
        'metadata_source': metadata_source or ('metadata' if raw else 'heuristic'),
        'target_os': target_os,
        'mitre_tactics': _dedupe(tactics),
        'mitre_techniques': techniques,
        'risk_level': level,
        'risk_flags': flags,
        'risk_reasons': reasons,
        'privileged': bool_flags['privileged'],
        'network': bool_flags['network'],
        'disk': bool_flags['disk'],
        'destructive': bool_flags['destructive'],
        'noisy': bool_flags['noisy'],
        'parameters': parameters,
        'cleanup': s('cleanup'),
        'companion_specs': companions,
        'content_hash': hashlib.sha256(content.encode('utf-8')).hexdigest(),
    }


def _payload_metadata_for_file(src: Path, source_id: str, category, label,
                               description='', rel_key: str = '', root=None,
                               target_os=None, source_commit: str = '') -> Dict:
    """Read a payload file + sidecar/index metadata and return its metadata."""
    try:
        content = Path(src).read_text(encoding='utf-8', errors='replace')
    except OSError:
        content = ''
    raw, meta_src = _payload_sidecar_metadata(Path(src), rel_key, root)
    raw = dict(raw) if isinstance(raw, dict) else {}
    raw.setdefault('category', category or '')
    if rel_key:
        raw.setdefault('rel', rel_key)
    meta = _normalize_payload_metadata(
        raw, content, description=description, target_os=target_os,
        base_commit=source_commit, metadata_source=meta_src or 'heuristic')
    if description and not meta.get('description'):
        meta['description'] = description
    return meta


def _compat_for_text(text: str) -> Dict:
    duck = RubberDuckyScript()
    ok = duck.parse_ducky_format(text)
    return {
        'compat': 'ok' if ok else 'unsupported',
        'error_count': len(duck.errors),
        'first_error': duck.errors[0] if duck.errors else '',
    }



def _read_companion_bytes(parent: Path, rel_path: str):
    """Read one companion file safely (inside ``parent``, bounded size)."""
    rel = _safe_companion_rel(rel_path)
    if not rel:
        return None, 'Invalid companion path'
    try:
        parent = Path(parent).resolve()
        raw_target = parent / rel
        if raw_target.is_symlink():
            return None, f'Refusing symbolic-link companion: {rel}'
        target = raw_target.resolve()
        if parent != target and parent not in target.parents:
            return None, 'Invalid companion path'
        if not target.is_file():
            return None, f'Companion file not found: {rel}'
        if target.stat().st_size > PAYLOAD_COMPANION_MAX_BYTES:
            return None, f'Companion file too large: {rel}'
        return target.read_bytes(), ''
    except OSError as e:
        return None, str(e)


def _apply_inline_companions(source: str, parent: Path, companions: List[Dict],
                             only=None):
    """Replace {{B64:file}} / $B64_FILE tokens with base64 companion contents.

    Companion files that are not referenced by an inline token are skipped
    without reading them (so this is safe to call even when no bundle is
    requested).
    """
    transformed = source
    inlined = []
    errors = []
    only_set = set(only) if only else None
    for comp in companions or []:
        rel = comp.get('path') or comp.get('name')
        name = comp.get('name') or comp.get('file')
        if not rel or not name:
            continue
        if only_set is not None and name not in only_set and rel not in only_set:
            continue
        sanitized = re.sub(r'[^A-Za-z0-9]+', '_', name).strip('_').upper()
        token_pats = [
            r'\{\{\s*B64\s*:\s*' + re.escape(rel) + r'\s*\}\}',
            r'\{\{\s*B64\s*:\s*' + re.escape(name) + r'\s*\}\}',
            r'\{\{\s*FILE_B64\s*:\s*' + re.escape(rel) + r'\s*\}\}',
            r'\{\{\s*FILE_B64\s*:\s*' + re.escape(name) + r'\s*\}\}',
        ]
        literal_tokens = (
            f'{{{{B64:{rel}}}}}', f'{{{{B64:{name}}}}}',
            f'{{{{FILE_B64:{rel}}}}}', f'{{{{FILE_B64:{name}}}}}',
            f'${{B64_{sanitized}}}', f'$B64_{sanitized}',
        )
        if not any(tok in transformed for tok in literal_tokens) and not any(
                re.search(pat, transformed) for pat in token_pats):
            continue
        data, err = _read_companion_bytes(parent, rel)
        if err:
            errors.append(err)
            continue
        b64 = base64.b64encode(data).decode('ascii')
        before = transformed
        for token in literal_tokens:
            if token in transformed:
                transformed = transformed.replace(token, b64)
        for pat in token_pats:
            transformed = re.sub(pat, lambda _m, v=b64: v, transformed)
        if transformed != before:
            inlined.append(name)
    return transformed, _dedupe(inlined), errors


def _stage_payload_companions(src_parent: Path, dst_name: str,
                              companions: List[Dict], only=None):
    """Copy companion files to files/rubber-ducky/<script-stem>_files/."""
    installed = []
    errors = []
    bundle_name = Path(dst_name).stem + '_files'
    only_set = set(only) if only else None
    selected = []
    for comp in companions or []:
        if not comp.get('name') or not comp.get('path'):
            continue
        if only_set is not None and comp['name'] not in only_set and comp['path'] not in only_set:
            continue
        selected.append(comp)
    if not selected:
        return {'companions_installed': [], 'bundle_dir': '', 'errors': []}
    if len(selected) > PAYLOAD_COMPANION_MAX_FILES:
        return {'companions_installed': [], 'bundle_dir': '',
                'errors': [f'Too many companion files (max {PAYLOAD_COMPANION_MAX_FILES})']}
    # Read and validate every requested companion before creating anything,
    # so a refused symlink/oversize/missing file leaves no empty bundle dir.
    staged = []
    for comp in selected:
        data, err = _read_companion_bytes(src_parent, comp['path'])
        if err:
            errors.append(err)
            continue
        staged.append((comp, data))
    if errors:
        return {'companions_installed': [], 'bundle_dir': '', 'errors': errors}
    bundle_dir = Path(DEFAULT_SCRIPTS_DIR) / bundle_name
    try:
        if bundle_dir.is_symlink():
            return {'companions_installed': [], 'bundle_dir': '',
                    'errors': ['Bundle directory must not be a symbolic link']}
        bundle_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        return {'companions_installed': [], 'bundle_dir': '', 'errors': [str(e)]}
    for comp, data in staged:
        target = bundle_dir / comp['name']
        try:
            if target.is_symlink():
                errors.append(f'Refusing symbolic-link companion target: {comp["name"]}')
                continue
            target.write_bytes(data)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            installed.append(f'{bundle_name}/{comp["name"]}')
        except OSError as e:
            errors.append(str(e))
    return {'companions_installed': installed, 'bundle_dir': bundle_name,
            'errors': errors}


# Curated discovery index. Built-in sources are always present; the extra
# entries are suggestions a user can add (or copy/adapt) from the source
# registry UI. Any Git URL (GitHub/GitLab/Codeberg/Forgejo/self-hosted) or
# local folder can be registered as a custom source.
CURATED_PAYLOAD_SOURCES = (
    {
        'id': 'hak5', 'name': 'Hak5 USB Rubber Ducky', 'short': 'Hak5',
        'repo_url': 'https://github.com/hak5/usbrubberducky-payloads.git',
        'forge': 'github', 'branch': '', 'subpath': '', 'layout': 'hak5',
        'prefix': HAK5_INSTALL_PREFIX, 'trust': 'trusted',
        'auto_clone': False, 'builtin': True,
        'notes': 'Official Hak5 USB Rubber Ducky payload library.',
    },
    {
        'id': 'duckyscript', 'name': 'DuckyScriptPayloads (UndedInside)',
        'short': 'DuckyScriptPayloads',
        'repo_url': 'https://github.com/UndedInside/DuckyScriptPayloads.git',
        'forge': 'github', 'branch': '', 'subpath': '', 'layout': 'flat',
        'prefix': 'duckyscript_', 'trust': 'curated',
        'auto_clone': True, 'builtin': True,
        'notes': 'Small flat .txt collection, safe to auto-clone.',
    },
    {
        'id': 'dsymbol', 'name': 'ducky-payloads (dsymbol)', 'short': 'dsymbol',
        'repo_url': 'https://github.com/dsymbol/ducky-payloads.git',
        'forge': 'github', 'branch': '', 'subpath': '',
        'layout': 'payload_dirs', 'prefix': 'dsymbol_', 'trust': 'curated',
        'auto_clone': True, 'builtin': True,
        'notes': 'Nested payload.txt payloads with companion helpers.',
    },
    {
        'id': 'flipper', 'name': 'Flipper BadUSB payloads (my-flipper-shits)',
        'short': 'Flipper',
        'repo_url': 'https://github.com/aleff-github/my-flipper-shits.git',
        'forge': 'github', 'branch': '', 'subpath': '',
        'layout': 'payload_dirs', 'prefix': 'flipper_', 'trust': 'curated',
        'auto_clone': False, 'builtin': True,
        'notes': 'Large Flipper BadUSB collection; pull on demand.',
    },
    {
        'id': 'gitlab-ducky-mirror',
        'name': 'Rubber Ducky payloads (GitLab mirror)',
        'short': 'GitLab ducky',
        'repo_url': 'https://gitlab.com/peteneve/rubber-ducky-payloads.git',
        'forge': 'gitlab', 'branch': 'master', 'subpath': '',
        'layout': 'hak5', 'prefix': 'gitlabducky_', 'trust': 'community',
        'auto_clone': False, 'builtin': False,
        'notes': 'Community GitLab mirror; review payloads before installing.',
    },
    {
        'id': 'gitlab-badusb',
        'name': 'BadUSB payload collection (GitLab)',
        'short': 'GitLab BadUSB',
        'repo_url': 'https://gitlab.com/Tr3m0r-404/payloads.git',
        'forge': 'gitlab', 'branch': 'main', 'subpath': '',
        'layout': 'payload_dirs', 'prefix': 'gitlabbadusb_',
        'trust': 'community', 'auto_clone': False, 'builtin': False,
        'notes': 'Mixed Hak5/Flipper payload collection on GitLab; adjust '
                 'layout or subpath after adding if needed.',
    },
    {
        'id': 'gitlab-flipper-scripts',
        'name': 'Flipper scripts (GitLab)',
        'short': 'GitLab Flipper',
        'repo_url': 'https://gitlab.com/afsh4ck/flipper-scripts.git',
        'forge': 'gitlab', 'branch': 'main', 'subpath': '',
        'layout': 'payload_dirs', 'prefix': 'gitlabflipper_',
        'trust': 'community', 'auto_clone': False, 'builtin': False,
        'notes': 'Flipper BadUSB scripts on GitLab; pick the right subpath.',
    },
)

PAYLOAD_SOURCE_FORGE_TEMPLATES = (
    {
        'forge': 'github',
        'repo_url': 'https://github.com/<owner>/<repo>.git',
        'notes': 'GitHub repository (default branch or branch field).',
    },
    {
        'forge': 'gitlab',
        'repo_url': 'https://gitlab.com/<group>/<repo>.git',
        'notes': 'GitLab repository; branch and subpath are supported.',
    },
    {
        'forge': 'codeberg',
        'repo_url': 'https://codeberg.org/<owner>/<repo>.git',
        'notes': 'Codeberg/Forgejo repository; public HTTPS clone works '
                 'without credentials.',
    },
    {
        'forge': 'self-hosted',
        'repo_url': 'https://git.example.org/<group>/<repo>.git',
        'notes': 'Any self-hosted Git HTTP(S)/SSH remote, or a local_path '
                 'folder for an already-cloned checkout.',
    },
)


def _normalize_source_spec(raw, builtin=None) -> Optional[Dict]:
    spec = dict(builtin or {})
    raw = raw if isinstance(raw, dict) else {}
    spec.update({k: v for k, v in raw.items() if v is not None})
    sid = str(spec.get('id') or '').strip().lower()
    if not sid:
        return None
    spec['id'] = sid
    spec['name'] = str(spec.get('name') or sid).strip() or sid
    spec['short'] = str(spec.get('short') or spec['name']).strip() or spec['name']
    spec['repo_url'] = str(spec.get('repo_url') or '').strip()
    spec['local_path'] = str(spec.get('local_path') or '').strip()
    spec['branch'] = str(spec.get('branch') or '').strip()
    subpath = str(spec.get('subpath') or '').strip().strip('/')
    spec['subpath'] = _safe_companion_rel(subpath) or '' if subpath else ''
    layout = str(spec.get('layout') or '').strip().lower()
    if layout not in PAYLOAD_SOURCE_LAYOUTS:
        layout = 'hak5' if sid == 'hak5' else 'payload_dirs'
    spec['layout'] = layout
    trust = str(spec.get('trust') or '').strip().lower()
    if trust not in PAYLOAD_TRUST_LEVELS:
        if builtin:
            trust = 'trusted' if sid == 'hak5' else 'curated'
        else:
            trust = 'untrusted'
    spec['trust'] = trust
    prefix = spec.get('prefix')
    if prefix is None or str(prefix) == '':
        prefix = HAK5_INSTALL_PREFIX if layout == 'hak5' else f'{sid}_'
    spec['prefix'] = str(prefix)
    spec['auto_clone'] = bool(spec.get('auto_clone', False))
    pinned = str(spec.get('pinned_commit') or '').strip()
    spec['pinned_commit'] = pinned
    spec['env'] = str(spec.get('env') or '').strip()
    clone_dir = str(spec.get('clone_dir') or '').strip()
    if not clone_dir:
        clone_dir = f'ragnar-payload-{sid}' if not builtin else sid
    spec['clone_dir'] = clone_dir
    spec['custom'] = bool(spec.get('custom', not bool(builtin)))
    return spec


def _load_payload_registry_entries() -> List[Dict]:
    raw = _read_json_file(payload_sources_registry_path(), 1024 * 1024)
    if isinstance(raw, dict):
        raw = raw.get('sources', [])
    if not isinstance(raw, list):
        return []
    return [dict(e) for e in raw
            if isinstance(e, dict) and str(e.get('id') or '').strip()]


def _save_payload_registry_entries(entries: List[Dict]) -> None:
    _write_json_file(payload_sources_registry_path(), {
        'version': 1,
        'sources': entries,
    })


def _all_payload_source_specs() -> List[Dict]:
    specs = []
    by_id = {}
    for raw in PAYLOAD_SOURCE_SPECS:
        spec = _normalize_source_spec(raw, builtin=raw)
        if not spec:
            continue
        spec['custom'] = False
        specs.append(spec)
        by_id[spec['id']] = spec
    for entry in _load_payload_registry_entries():
        sid = str(entry.get('id') or '').strip().lower()
        if not sid:
            continue
        if sid in by_id:
            idx = next(i for i, s in enumerate(specs) if s['id'] == sid)
            merged = dict(specs[idx])
            merged.update({k: v for k, v in entry.items() if k != 'id'})
            merged['id'] = sid
            builtin = next((b for b in PAYLOAD_SOURCE_SPECS
                            if b.get('id') == sid), specs[idx])
            norm = _normalize_source_spec(merged, builtin=builtin)
            if norm:
                norm['custom'] = False
                specs[idx] = norm
                by_id[sid] = norm
        else:
            entry = dict(entry)
            entry['custom'] = True
            norm = _normalize_source_spec(entry, builtin={})
            if norm and norm['id']:
                norm['custom'] = True
                specs.append(norm)
                by_id[norm['id']] = norm
    return specs


def _payload_source_forge(spec: Dict) -> str:
    if spec.get('local_path') or not spec.get('repo_url'):
        return 'local'
    url = str(spec.get('repo_url') or '').lower()
    if 'github.com' in url:
        return 'github'
    if 'gitlab' in url:
        return 'gitlab'
    if 'codeberg.org' in url:
        return 'codeberg'
    return 'self-hosted'


def payload_source_registry() -> Dict:
    """Return the data-driven registry specs + curated discovery index."""
    path = payload_sources_registry_path()
    specs = []
    for spec in _all_payload_source_specs():
        item = {k: spec.get(k) for k in (
            'id', 'name', 'short', 'repo_url', 'local_path', 'branch',
            'subpath', 'layout', 'prefix', 'trust', 'auto_clone',
            'pinned_commit', 'custom', 'env', 'clone_dir')}
        item['forge'] = _payload_source_forge(spec)
        specs.append(item)
    return {
        'success': True,
        'sources': specs,
        'curated': [dict(c) for c in CURATED_PAYLOAD_SOURCES],
        'forge_templates': [dict(t) for t in PAYLOAD_SOURCE_FORGE_TEMPLATES],
        'trust_levels': list(PAYLOAD_TRUST_LEVELS),
        'layouts': list(PAYLOAD_SOURCE_LAYOUTS),
        'config_path': str(path),
        'config_exists': path.is_file(),
    }


def upsert_payload_source(data) -> Dict:
    """Validate and persist one custom source in the registry file."""
    if not isinstance(data, dict):
        return {'success': False, 'error': 'Source definition must be an object'}
    sid = str(data.get('id') or '').strip().lower()
    if not re.match(r'^[a-z0-9][a-z0-9_-]{0,39}$', sid):
        return {'success': False,
                'error': 'Source id must be 1-40 chars: lowercase letters, digits, - or _'}
    builtin_ids = {s['id'] for s in PAYLOAD_SOURCE_SPECS}
    if sid in builtin_ids:
        return {'success': False,
                'error': f'{sid} is a built-in source id; choose another id'}
    repo_url = str(data.get('repo_url') or '').strip()
    local_path = str(data.get('local_path') or '').strip()
    if repo_url and not re.match(r'^(https?://|ssh://|git://|git@|file://)', repo_url, re.IGNORECASE):
        if not local_path and (repo_url.startswith(('/', '~', './')) or Path(repo_url).expanduser().exists()):
            local_path, repo_url = repo_url, ''
        else:
            return {'success': False,
                    'error': 'repo_url must be an https://, ssh://, git:// or git@ Git URL'}
    if not repo_url and not local_path:
        return {'success': False, 'error': 'Enter a Git repo URL or a local folder path'}
    if local_path:
        lp = Path(local_path).expanduser()
        if not lp.is_dir():
            return {'success': False, 'error': f'Local folder not found: {local_path}'}
        local_path = str(lp.resolve())
    layout = str(data.get('layout') or 'payload_dirs').strip().lower()
    if layout not in PAYLOAD_SOURCE_LAYOUTS:
        return {'success': False,
                'error': f'layout must be one of: {", ".join(PAYLOAD_SOURCE_LAYOUTS)}'}
    trust = str(data.get('trust') or 'untrusted').strip().lower()
    if trust not in PAYLOAD_TRUST_LEVELS:
        return {'success': False,
                'error': f'trust must be one of: {", ".join(PAYLOAD_TRUST_LEVELS)}'}
    prefix = str(data.get('prefix') or f'{sid}_').strip()
    if not re.match(r'^[A-Za-z0-9._-]{0,40}$', prefix):
        return {'success': False,
                'error': 'prefix may only contain letters, digits, dot, underscore and dash (max 40)'}
    branch = str(data.get('branch') or '').strip()
    if branch and (not re.match(r'^[A-Za-z0-9._/-]{1,100}$', branch) or '..' in branch):
        return {'success': False, 'error': 'Invalid branch name'}
    subpath = str(data.get('subpath') or '').strip().strip('/')
    if subpath and _safe_companion_rel(subpath) is None:
        return {'success': False, 'error': 'subpath must be a relative path inside the repo'}
    pinned = str(data.get('pinned_commit') or '').strip()
    if pinned and not re.match(r'^[0-9a-fA-F]{7,40}$', pinned):
        return {'success': False,
                'error': 'pinned_commit must be a 7-40 character Git commit hash'}
    entry = {
        'id': sid,
        'name': str(data.get('name') or sid).strip() or sid,
        'short': str(data.get('short') or data.get('name') or sid).strip() or sid,
        'repo_url': repo_url,
        'local_path': local_path,
        'branch': branch,
        'subpath': subpath,
        'layout': layout,
        'prefix': prefix,
        'trust': trust,
        'auto_clone': bool(data.get('auto_clone')) and trust != 'untrusted',
        'pinned_commit': pinned,
        'custom': True,
    }
    entries = [e for e in _load_payload_registry_entries()
               if str(e.get('id') or '').strip().lower() != sid]
    entries.append(entry)
    try:
        _save_payload_registry_entries(entries)
    except Exception as e:
        logger.error(f"Could not save payload source registry: {e}")
        return {'success': False, 'error': str(e)}
    spec = _payload_source_spec(sid) or _normalize_source_spec(entry, {})
    spec = dict(spec or {})
    spec['forge'] = _payload_source_forge(spec)
    return {'success': True, 'source': spec, 'registry': payload_source_registry()}


def remove_payload_source(source_id) -> Dict:
    sid = str(source_id or '').strip().lower()
    if sid in {s['id'] for s in PAYLOAD_SOURCE_SPECS}:
        return {'success': False,
                'error': f'{sid} is a built-in source and cannot be removed'}
    entries = _load_payload_registry_entries()
    kept = [e for e in entries
            if str(e.get('id') or '').strip().lower() != sid]
    if len(kept) == len(entries):
        return {'success': False, 'error': f'Custom source not found: {sid}'}
    try:
        _save_payload_registry_entries(kept)
    except Exception as e:
        return {'success': False, 'error': str(e)}
    return {'success': True, 'id': sid, 'registry': payload_source_registry()}


# ---------------------------------------------------------------------------
# Engagement / operation profile
# ---------------------------------------------------------------------------

_ENGAGEMENT_FIELDS = ('engagement', 'authorization_ref', 'operator', 'scope_notes')
_ENGAGEMENT_MAX_LEN = {
    'engagement': 200, 'authorization_ref': 200,
    'operator': 120, 'scope_notes': 4000,
}


def _clean_engagement(data: Dict) -> Dict:
    data = data if isinstance(data, dict) else {}
    out = {}
    for key in _ENGAGEMENT_FIELDS:
        val = data.get(key, '')
        out[key] = str(val).strip() if val is not None else ''
        if key != 'scope_notes':
            out[key] = re.sub(r'[\r\n]+', ' ', out[key])
    return out


def get_engagement_profile() -> Dict:
    raw = _read_json_file(engagement_profile_path(), 256 * 1024)
    prof = _clean_engagement(raw if isinstance(raw, dict) else {})
    prof['updated_at'] = str(raw.get('updated_at') or '') if isinstance(raw, dict) else ''
    prof['configured'] = any(prof[key] for key in _ENGAGEMENT_FIELDS)
    return prof


def save_engagement_profile(data) -> Dict:
    if not isinstance(data, dict):
        return {'success': False, 'error': 'Engagement profile must be an object'}
    merged = get_engagement_profile()
    merged.update({k: v for k, v in data.items() if k in _ENGAGEMENT_FIELDS})
    prof = _clean_engagement(merged)
    for key, limit in _ENGAGEMENT_MAX_LEN.items():
        if len(prof[key]) > limit:
            return {'success': False,
                    'error': f'{key} is too long (max {limit} characters)'}
    prof['updated_at'] = datetime.now(timezone.utc).isoformat()
    try:
        _write_json_file(engagement_profile_path(), prof)
    except Exception as e:
        logger.error(f"Could not save engagement profile: {e}")
        return {'success': False, 'error': str(e)}
    return {'success': True, 'profile': get_engagement_profile()}


# ---------------------------------------------------------------------------
# Payload hash pins (detect a pulled/updated file drifting from what was
# reviewed) and the installed-payload metadata ledger.
# ---------------------------------------------------------------------------

def _pin_key(source_id, rel) -> str:
    return f"{str(source_id or '').strip().lower()}:{rel or ''}"


def _load_payload_pins() -> Dict:
    raw = _read_json_file(payload_pins_path(), 1024 * 1024)
    if isinstance(raw, dict) and isinstance(raw.get('pins'), dict):
        raw = raw['pins']
    if not isinstance(raw, dict):
        return {}
    out = {}
    for key, val in raw.items():
        if isinstance(val, dict) and val.get('hash'):
            out[str(key)] = val
    return out


def _save_payload_pins(pins: Dict) -> None:
    _write_json_file(payload_pins_path(), {'version': 1, 'pins': pins})


def list_payload_pins() -> Dict:
    pins = _load_payload_pins()
    entries = []
    for key, val in pins.items():
        item = dict(val)
        item['key'] = key
        entries.append(item)
    entries.sort(key=lambda x: str(x.get('pinned_at') or ''), reverse=True)
    return {'success': True, 'pins': entries, 'count': len(entries)}


def pin_payload_hash(source_id, rel) -> Dict:
    detail = get_payload_source_details(source_id, rel)
    if not detail.get('success'):
        return {'success': False, 'error': detail.get('error', 'Payload not found')}
    sid = str(source_id or '').strip().lower()
    rel_key = detail.get('rel') or rel
    content_hash = detail.get('content_hash') or hashlib.sha256(
        (detail.get('content') or '').encode('utf-8')).hexdigest()
    pin = {
        'source': sid,
        'rel': rel_key,
        'name': detail.get('name') or rel_key,
        'label': detail.get('label') or detail.get('name') or rel_key,
        'hash': content_hash,
        'pinned_at': datetime.now(timezone.utc).isoformat(),
    }
    try:
        pins = _load_payload_pins()
        pins[_pin_key(sid, rel_key)] = pin
        _save_payload_pins(pins)
    except Exception as e:
        logger.error(f"Could not save payload pin: {e}")
        return {'success': False, 'error': str(e)}
    return {'success': True, 'pin': pin, 'hash_mismatch': False}


def unpin_payload_hash(source_id, rel) -> Dict:
    sid = str(source_id or '').strip().lower()
    pins = _load_payload_pins()
    removed = []
    for key in list(pins.keys()):
        val = pins.get(key) or {}
        if key == _pin_key(sid, rel) or (
                val.get('source') == sid and val.get('rel') == rel):
            removed.append(key)
            del pins[key]
    if not removed:
        return {'success': False, 'error': 'Payload is not pinned'}
    try:
        _save_payload_pins(pins)
    except Exception as e:
        return {'success': False, 'error': str(e)}
    return {'success': True, 'source': sid, 'rel': rel}


def _annotate_payload_pin(source_id, item: Dict, pins=None) -> Dict:
    pins = pins if pins is not None else _load_payload_pins()
    key = _pin_key(source_id, item.get('rel', ''))
    pin = pins.get(key)
    if pin:
        item['pinned'] = True
        item['pinned_hash'] = pin.get('hash', '')
        item['pinned_at'] = pin.get('pinned_at', '')
        current = item.get('content_hash') or ''
        item['hash_mismatch'] = bool(current and item['pinned_hash'] != current)
    else:
        item['pinned'] = False
        item['pinned_hash'] = ''
        item['pinned_at'] = ''
        item['hash_mismatch'] = False
    return item


def _load_payload_installs() -> Dict:
    raw = _read_json_file(payload_installs_path(), 4 * 1024 * 1024)
    if isinstance(raw, dict) and isinstance(raw.get('installs'), dict):
        raw = raw['installs']
    return raw if isinstance(raw, dict) else {}


def _save_payload_installs(data: Dict) -> None:
    _write_json_file(payload_installs_path(), {'version': 1, 'installs': data})


def _record_payload_install(name: str, source_id: str, rel: str,
                            metadata: Dict, installed_hash: str,
                            source_hash: str, parameters=None,
                            companions=None, rendered: bool = False) -> None:
    """Best-effort ledger so installed scripts keep risk metadata/provenance."""
    try:
        ledger = _load_payload_installs()
        meta_summary = {k: metadata.get(k) for k in (
            'title', 'author', 'license', 'commit', 'source_url',
            'target_os', 'mitre_tactics', 'mitre_techniques', 'risk_level',
            'risk_flags', 'risk_reasons', 'privileged', 'network', 'disk',
            'destructive', 'noisy', 'parameters', 'cleanup', 'tags',
            'metadata_source')}
        ledger[str(name)] = {
            'name': str(name),
            'source': str(source_id or ''),
            'rel': str(rel or ''),
            'installed_hash': installed_hash,
            'source_hash': source_hash,
            'rendered': bool(rendered),
            'parameters_used': [p.get('name') for p in (parameters or [])
                                if isinstance(p, dict) and p.get('name')],
            'companions': list(companions or []),
            'installed_at': datetime.now(timezone.utc).isoformat(),
            'metadata': meta_summary,
        }
        _save_payload_installs(ledger)
    except Exception as e:
        logger.warning(f"Could not update payload install ledger: {e}")


def get_installed_payload_metadata(name: str, current_source=None) -> Dict:
    entry = _load_payload_installs().get(str(name or ''))
    if not isinstance(entry, dict):
        return {}
    out = dict(entry)
    if current_source is not None:
        out['stale'] = script_revision(current_source) != entry.get('installed_hash')
    return out


def _forget_payload_install(name: str) -> None:
    try:
        ledger = _load_payload_installs()
        if str(name) in ledger:
            del ledger[str(name)]
            _save_payload_installs(ledger)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Risk assessment + preflight summary for execution arming.
# ---------------------------------------------------------------------------

def assess_payload_risk(source: str, metadata=None, name: str = '',
                        description: str = '', category: str = '',
                        label: str = '') -> Dict:
    meta = _normalize_payload_metadata(
        metadata if isinstance(metadata, dict) else {}, source or '',
        description=description, metadata_source=(
            'metadata' if isinstance(metadata, dict) and metadata else 'heuristic'))
    level = meta['risk_level']
    techniques = meta['mitre_techniques']
    tactics = meta['mitre_tactics']
    side_effects = list(meta['risk_reasons'])
    if not side_effects:
        side_effects = ['No destructive, credential or network behaviour '
                        'detected by static analysis.']
    preflight = {
        'side_effects': side_effects,
        'requires_admin': bool(meta['privileged']),
        'network_activity': bool(meta['network']),
        'writes_to_disk': bool(meta['disk']),
        'destructive': bool(meta['destructive']),
        'noisy': bool(meta['noisy']),
        'flags': list(meta['risk_flags']),
        'mitre_tactics': tactics,
        'mitre_techniques': techniques,
        'cleanup': meta.get('cleanup') or '',
    }
    return {
        'name': name,
        'level': level,
        'risk_level': level,
        'high_risk': level == 'high',
        'requires_arming': level == 'high',
        'flags': list(meta['risk_flags']),
        'risk_flags': list(meta['risk_flags']),
        'reasons': list(meta['risk_reasons']),
        'risk_reasons': list(meta['risk_reasons']),
        'mitre': {'tactics': tactics, 'techniques': techniques},
        'mitre_tactics': tactics,
        'mitre_techniques': techniques,
        'privileged': bool(meta['privileged']),
        'network': bool(meta['network']),
        'disk': bool(meta['disk']),
        'destructive': bool(meta['destructive']),
        'noisy': bool(meta['noisy']),
        'parameters': meta['parameters'],
        'cleanup': meta.get('cleanup') or '',
        'preflight': preflight,
        'revision': script_revision(source or ''),
        'metadata_source': meta.get('metadata_source', 'heuristic'),
    }


def installed_script_risk(script_name: str, content: str) -> Dict:
    """Risk assessment using the install ledger when the script is unmodified."""
    ledger = get_installed_payload_metadata(script_name, current_source=content)
    meta_doc = None
    if ledger and not ledger.get('stale'):
        meta_doc = ledger.get('metadata') if isinstance(ledger.get('metadata'), dict) else None
    risk = assess_payload_risk(content, metadata=meta_doc,
                               name=script_name or '')
    if ledger:
        risk['source'] = ledger.get('source', '')
        risk['rel'] = ledger.get('rel', '')
        risk['installed_metadata_stale'] = bool(ledger.get('stale'))
        if ledger.get('stale'):
            risk['metadata_source'] = 'heuristic (installed copy modified)'
    return risk


def preflight_script(script_name=None, source=None, device: str = '',
                     metadata=None) -> Dict:
    """Preflight side-effect summary for a script before execution."""
    if source is None:
        if not script_name:
            return {'success': False, 'error': 'Script or source required'}
        read = read_workspace_script(script_name)
        if not read.get('success'):
            return {'success': False,
                    'error': read.get('error', 'Script not found')}
        content = read.get('source', '')
        name = read.get('name') or script_name
        revision = read.get('revision') or script_revision(content)
    else:
        if not isinstance(source, str):
            return {'success': False, 'error': 'Source must be text'}
        content = source
        name = script_name or 'inline.ducky'
        revision = script_revision(content)
    if metadata is not None:
        risk = assess_payload_risk(content, metadata=metadata, name=name)
    else:
        risk = installed_script_risk(name, content)
    check = check_script_source(content)
    sim = check.get('simulation') if isinstance(check.get('simulation'), dict) else {}
    check_summary = {
        'success': bool(check.get('success')),
        'errors': list(check.get('errors') or []),
        'warnings': list(check.get('warnings') or []),
        'command_count': int(check.get('command_count') or 0),
        'estimated_seconds': sim.get('estimated_seconds'),
        'simulated_executions': sim.get('executed'),
    }
    engagement = get_engagement_profile()
    return {
        'success': True,
        'name': name,
        'device': device or '',
        'revision': revision,
        'risk': risk,
        'level': risk['level'],
        'requires_arming': risk['requires_arming'],
        'high_risk': risk['high_risk'],
        'preflight': risk['preflight'],
        'check': check_summary,
        'engagement': engagement,
        'installed_metadata': {
            'source': risk.get('source', ''),
            'rel': risk.get('rel', ''),
            'stale': risk.get('installed_metadata_stale', False),
        } if risk.get('source') else {},
    }


# ---------------------------------------------------------------------------
# Additional DuckyScript payload libraries (multi-source payload library).
#
# Hak5's repo is huge and requires a manual clone, so it stays the primary
# source; these smaller community collections are discovered the same way
# (env override, sibling of the Ragnar checkout, home, /home/pi, /home/ragnar)
# and can be cloned/updated on demand from the dashboard.
#
# Layouts:
#   flat          — <source>/**/*.txt                 (UndedInside/DuckyScriptPayloads)
#   payload_dirs  — <source>/payloads/<Name>/payload.txt
#                   or <source>/<OS>/<Cat>/<Name>/payload.txt
#                                                     (dsymbol/ducky-payloads,
#                                                      aleff-github/my-flipper-shits)
# ---------------------------------------------------------------------------
PAYLOAD_SOURCE_SPECS = (
    {
        'id': 'hak5',
        'name': 'Hak5 USB Rubber Ducky',
        'short': 'Hak5',
        'repo_url': 'https://github.com/hak5/usbrubberducky-payloads.git',
        'env': 'HAK5_DUCKY_DIR',
        'clone_dir': 'usbrubberducky-payloads',
        'layout': 'hak5',
        'prefix': HAK5_INSTALL_PREFIX,
        'auto_clone': False,
    },
    {
        'id': 'duckyscript',
        'name': 'DuckyScriptPayloads (UndedInside)',
        'short': 'DuckyScriptPayloads',
        'repo_url': 'https://github.com/UndedInside/DuckyScriptPayloads.git',
        'env': 'DUCKYSCRIPT_PAYLOADS_DIR',
        'clone_dir': 'DuckyScriptPayloads',
        'layout': 'flat',
        'prefix': 'duckyscript_',
        'auto_clone': True,
    },
    {
        'id': 'dsymbol',
        'name': 'ducky-payloads (dsymbol)',
        'short': 'dsymbol',
        'repo_url': 'https://github.com/dsymbol/ducky-payloads.git',
        'env': 'DSYMBOL_DUCKY_DIR',
        'clone_dir': 'ducky-payloads',
        'layout': 'payload_dirs',
        'prefix': 'dsymbol_',
        'auto_clone': True,
    },
    {
        'id': 'flipper',
        'name': 'Flipper BadUSB payloads (my-flipper-shits)',
        'short': 'Flipper',
        'repo_url': 'https://github.com/aleff-github/my-flipper-shits.git',
        'env': 'FLIPPER_PAYLOADS_DIR',
        'clone_dir': 'my-flipper-shits',
        'layout': 'payload_dirs',
        'prefix': 'flipper_',
        'auto_clone': False,
    },
)

_payload_sync_lock = threading.Lock()
_payload_sync_last = {}  # source id -> (monotonic ts, status dict)
PAYLOAD_SYNC_MIN_INTERVAL = 30


def _payload_source_spec(source_id) -> Optional[Dict]:
    sid = str(source_id or '').strip().lower()
    for spec in _all_payload_source_specs():
        if spec['id'] == sid:
            return spec
    return None


def _payload_source_bases() -> List[Path]:
    """Parent directories searched for <base>/<clone_dir> checkouts."""
    ragnar_root = Path(__file__).resolve().parent.parent
    bases = []
    root_env = os.environ.get('RAGNAR_PAYLOAD_SOURCES_DIR')
    if root_env:
        bases.append(Path(root_env).expanduser())
    bases += [
        ragnar_root.parent,      # sibling of the Ragnar checkout
        Path.home(),
        Path('/home/ragnar'),
        Path('/home/pi'),
    ]
    return bases



def _payload_source_candidate_dirs(spec) -> List[Path]:
    candidates = []
    if spec.get('local_path'):
        candidates.append(Path(spec['local_path']).expanduser())
    env_name = spec.get('env')
    env = os.environ.get(env_name) if env_name else None
    if env:
        candidates.append(Path(env).expanduser())
    for base in _payload_source_bases():
        candidates.append(base / spec['clone_dir'])
    return candidates



def _payload_source_repo_dir(spec) -> Optional[Path]:
    """Return the existing checkout root for ``spec``, or None."""
    if spec.get('local_path'):
        try:
            p = Path(spec['local_path']).expanduser()
            if p.is_dir():
                return p.resolve()
        except OSError:
            pass
        return None
    if spec['layout'] == 'hak5' and spec['id'] == 'hak5' and not spec.get('custom'):
        for c in _hak5_candidate_dirs():
            try:
                if (c / HAK5_LIBRARY_SUBDIR).is_dir():
                    return c.resolve()
            except Exception:
                continue
        return None
    layout = spec['layout']
    for c in _payload_source_candidate_dirs(spec):
        try:
            if not c.is_dir():
                continue
            if layout == 'flat':
                for p in c.rglob('*.txt'):
                    if p.is_file() and not p.name.lower().startswith('readme'):
                        return c.resolve()
            else:
                if (c / 'payloads').is_dir():
                    return c.resolve()
                if next(c.rglob('payload.txt'), None) is not None:
                    return c.resolve()
        except Exception:
            continue
    return None



def _payload_scan_root(spec, repo: Path) -> Optional[Path]:
    base = Path(repo)
    sub = str(spec.get('subpath') or '').strip().strip('/')
    if sub:
        cand = (base / sub)
        try:
            if not cand.is_dir():
                return None
        except OSError:
            return None
        base = cand.resolve()
    if spec['layout'] == 'hak5':
        sub_dir = base / HAK5_LIBRARY_SUBDIR
        if sub_dir.is_dir():
            return sub_dir.resolve()
        if spec['id'] == 'hak5':
            return None
        if (base / 'payloads').is_dir() and next(
                (base / 'payloads').rglob('payload.txt'), None) is not None:
            return (base / 'payloads').resolve()
        try:
            if next(base.rglob('payload.txt'), None) is not None:
                return base.resolve()
        except OSError:
            pass
        return None
    if spec['layout'] == 'payload_dirs':
        sub_dir = base / 'payloads'
        if sub_dir.is_dir() and next(sub_dir.rglob('payload.txt'), None) is not None:
            return sub_dir.resolve()
        return base.resolve()
    return base.resolve()



def payload_source_dir(source_id) -> Optional[Path]:
    """Locate the scan root of a cloned payload source, or None."""
    spec = _payload_source_spec(source_id)
    if not spec:
        return None
    if (spec['layout'] == 'hak5' and spec['id'] == 'hak5'
            and not spec.get('custom') and not spec.get('local_path')
            and not spec.get('subpath')):
        return hak5_library_dir()
    repo = _payload_source_repo_dir(spec)
    return _payload_scan_root(spec, repo) if repo else None


def _payload_install_name(prefix: str, parts, rel_key: str = '') -> str:
    """Build a collision-free ``<prefix><label>.ducky`` file name.

    Long path labels are truncated with a short hash of the install key so two
    deeply nested payloads that share a prefix cannot overwrite each other.
    """
    joined = '_'.join(str(p) for p in parts if str(p))
    cleaned = re.sub(r'[^A-Za-z0-9._-]+', '_', joined).strip('._-') or 'payload'
    if len(cleaned) > 160:
        digest = hashlib.sha1((rel_key or joined).encode('utf-8')).hexdigest()[:8]
        cleaned = cleaned[:151] + '_' + digest
    return _safe_script_name(f"{prefix}{cleaned}.ducky") or ''


def _payload_description(path: Path) -> str:
    description = _first_comment(path)
    if description.lower().startswith('title:'):
        description = description[6:].strip()
    return description


def _payload_extra_files(parent: Path) -> List[str]:
    try:
        skip = {'readme.md', 'readme.txt', 'payload.json',
                'payload-index.json', '.ragnar-payload-index.json'}
        return sorted(p.name for p in parent.iterdir()
                      if p.is_file()
                      and p.name != 'payload.txt'
                      and p.name.lower() not in skip
                      and not p.name.lower().endswith('.payload.json'))
    except OSError:
        return []


_PAYLOAD_OS_ORDER = ('windows', 'linux', 'macos')

_PAYLOAD_OS_META_TOKENS = {
    'windows': ('windows', 'win10', 'win11', 'win32', 'win64', 'win7', 'win8'),
    'linux': ('linux', 'gnu-linux', 'gnulinux', 'unix', 'ubuntu', 'debian',
              'kali', 'raspbian'),
    'macos': ('macos', 'mac-os', 'osx', 'darwin'),
}

_PAYLOAD_OS_CONTENT_PATTERNS = {
    'windows': (
        r'powershell', r'cmd\.exe', r'%appdata%', r'%temp%', r'%userprofile%',
        r'hkey_', r'\bwmic\b', r'\bschtasks\b', r'\bcertutil\b',
        r'\bbitsadmin\b', r'\breg(?:\.exe)?\s+add\b', r'[a-z]:\\',
        r'\bstart-process\b', r'\.ps1\b',
    ),
    'linux': (
        r'#!/bin/(?:ba|z)?sh', r'/bin/(?:ba)?sh', r'\bsudo\b', r'\bchmod\b',
        r'/etc/passwd', r'/etc/shadow', r'\bapt(?:-get)?\b', r'\bxdg-open\b',
        r'\bgnome-terminal\b', r'\bxfce4?-terminal\b', r'\bcrontab\b',
        r'\bsystemctl\b', r'\b(?:uname|id|whoami)\b',
    ),
    'macos': (
        r'\bosascript\b', r'terminal\.app', r'\bopen\s+-a\b',
        r'\bdefaults\s+write\b', r'\blaunchctl\b', r'\bpbcopy\b',
        r'\bpbpaste\b', r'/applications/', r'\bdscl\b', r'\bchflags\b',
    ),
}


def _payload_target_os(category, label, description='', content='') -> List[str]:
    """Best-effort target OS tags for a payload (from path/name + script text).

    Only strong signals are used so the Browse OS filter and "recommended for
    the detected host" view do not hide cross-platform payloads by mistake.
    Unknown payloads return an empty list and stay visible in the unfiltered
    view.
    """
    meta = f"{category or ''} {label or ''} {description or ''}".lower()
    found = set()
    for os_name, tokens in _PAYLOAD_OS_META_TOKENS.items():
        for tok in tokens:
            if re.search(r'(?<![a-z0-9])' + re.escape(tok) + r'(?![a-z0-9])', meta):
                found.add(os_name)
                break
    text = (content or '')[:30000].lower()
    if text:
        for os_name, patterns in _PAYLOAD_OS_CONTENT_PATTERNS.items():
            for pat in patterns:
                if re.search(pat, text):
                    found.add(os_name)
                    break
    return [name for name in _PAYLOAD_OS_ORDER if name in found]


def _payload_file_target_os(path: Path, category, label, description='') -> List[str]:
    try:
        content = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        content = ''
    return _payload_target_os(category, label, description, content)


def _payload_install_state(src: Path, dst_name: str, header: str):
    """Return (installed, modified) for one library payload.

    The source file is only read when an installed copy actually exists, so
    listing the libraries stays cheap. ``modified`` means the copy in
    files/rubber-ducky/ no longer matches what installing from the library
    would write (it was edited locally).
    """
    if not dst_name:
        return False, False
    dst = DEFAULT_SCRIPTS_DIR / dst_name
    try:
        if not dst.is_file():
            return False, False
        body = src.read_text(encoding='utf-8', errors='replace')
        installed = dst.read_text(encoding='utf-8', errors='replace')
        return True, installed != header + body
    except OSError:
        return dst.is_file(), False


def _payload_source_git_info(repo: Optional[Path]) -> Dict:
    """Best-effort last-commit metadata for a cloned payload library."""
    if not repo:
        return {}
    try:
        if not (repo / '.git').exists():
            return {}
        r = _run_git(['log', '-1', '--format=%cI%x00%h%x00%s'], repo, 5)
        if r.returncode != 0 or not (r.stdout or '').strip():
            return {}
        parts = r.stdout.strip().split('\x00')
        return {
            'updated_at': parts[0].strip() if len(parts) > 0 else '',
            'commit': parts[1].strip() if len(parts) > 1 else '',
            'commit_subject': parts[2].strip() if len(parts) > 2 else '',
        }
    except Exception:
        return {}



def _payload_source_entry(spec) -> Dict:
    """List one payload source (also handles the legacy Hak5 layout)."""
    sid = spec['id']
    base = {
        'id': sid,
        'name': spec['name'],
        'short': spec['short'],
        'repo_url': spec['repo_url'],
        'prefix': spec['prefix'],
        'trust': spec.get('trust', 'untrusted'),
        'forge': _payload_source_forge(spec),
        'layout': spec.get('layout', 'payload_dirs'),
        'custom': bool(spec.get('custom')),
        'branch': spec.get('branch', ''),
        'subpath': spec.get('subpath', ''),
        'local_path': spec.get('local_path', ''),
        'pinned_commit': spec.get('pinned_commit', ''),
        'auto_clone': bool(spec.get('auto_clone')),
    }
    pins = _load_payload_pins()

    # Built-in Hak5 keeps its dedicated path (the global hak5 library
    # resolver) so existing install/listing behaviour is unchanged.
    if (spec['layout'] == 'hak5' and sid == 'hak5'
            and not spec.get('custom') and not spec.get('local_path')
            and not spec.get('subpath')):
        raw = list_hak5_payloads()
        payloads = []
        for p in raw.get('payloads', []):
            item = dict(p)
            item.update({'source': sid, 'source_name': spec['name'],
                         'source_short': spec['short'],
                         'trust': spec.get('trust', 'trusted')})
            payloads.append(_annotate_payload_pin(sid, item, pins))
        repo = _payload_source_repo_dir(spec)
        base.update({
            'available': bool(raw.get('available')),
            'root': raw.get('repo'),
            'repo': str(repo) if repo else None,
            'payloads': payloads,
            'count': len(payloads),
            'compatible': sum(1 for p in payloads if p.get('compat') == 'ok'),
            **_payload_source_git_info(repo),
        })
        return base

    repo = _payload_source_repo_dir(spec)
    root = payload_source_dir(sid)
    if not root:
        base.update({'available': False, 'root': None,
                     'repo': str(repo) if repo else None,
                     'payloads': [], 'count': 0, 'compatible': 0})
        return base

    payloads = []
    layout = spec['layout']
    git_info = _payload_source_git_info(repo)
    try:
        if layout == 'flat':
            entries = sorted(root.rglob('*.txt'))
        else:
            entries = sorted(root.rglob('payload.txt'))
    except OSError as e:
        logger.error(f"Error walking payload source {sid} at {root}: {e}")
        entries = []

    for src in entries:
        try:
            rel_path = src.relative_to(root)
            if any(part.startswith('.') for part in rel_path.parts):
                continue
            if layout == 'flat':
                if src.name.lower().startswith('readme'):
                    continue
                rel_key = rel_path.as_posix()
                stem_parts = rel_path.with_suffix('').parts
                if len(stem_parts) >= 2:
                    category = stem_parts[0]
                    name_parts = stem_parts[1:]
                else:
                    category = 'general'
                    name_parts = stem_parts
                label = '/'.join(name_parts)
                name = name_parts[-1] if name_parts else src.stem
                extra_files = []
            else:
                rel_dir = src.parent.relative_to(root)
                parts = rel_dir.parts
                if not parts:
                    if layout == 'hak5':
                        continue
                    continue
                rel_key = rel_dir.as_posix()
                if len(parts) >= 2:
                    category = parts[0]
                    name_parts = parts[1:]
                else:
                    category = 'general'
                    name_parts = parts
                label = '/'.join(name_parts)
                name = name_parts[-1]
                extra_files = _payload_extra_files(src.parent)
            info = _hak5_compat(src)
            description = _payload_description(src)
            dst_name = _payload_install_name(
                spec['prefix'], name_parts, f"{sid}:{rel_key}")
            header = (f"REM Installed from the {spec['name']} payload library: "
                      f"{rel_key}\n")
            target_os = _payload_file_target_os(
                src, category, label, description)
            installed, modified = _payload_install_state(src, dst_name, header)
            payload_meta = _payload_metadata_for_file(
                src, sid, category, label, description, rel_key=rel_key,
                root=root, target_os=target_os,
                source_commit=git_info.get('commit', ''))
            item = {
                'category': category,
                'name': name,
                'label': label,
                'rel': rel_key,
                'description': description,
                'size': src.stat().st_size,
                'extra_files': extra_files,
                'install_name': dst_name,
                'target_os': target_os,
                'installed': installed,
                'installed_modified': modified,
                'source': sid,
                'source_name': spec['name'],
                'source_short': spec['short'],
                'trust': spec.get('trust', 'untrusted'),
                **info,
                **payload_meta,
            }
            payloads.append(_annotate_payload_pin(sid, item, pins))
        except Exception as e:
            logger.error(f"Error reading payload {src} from {sid}: {e}")

    base.update({
        'available': True,
        'root': str(root),
        'repo': str(repo) if repo else None,
        'payloads': payloads,
        'count': len(payloads),
        'compatible': sum(1 for p in payloads if p.get('compat') == 'ok'),
        **git_info,
    })
    return base


def list_payload_source(source_id) -> Dict:
    spec = _payload_source_spec(source_id)
    if not spec:
        return {'id': str(source_id or ''), 'available': False, 'root': None,
                'payloads': [], 'count': 0, 'compatible': 0,
                'error': f'Unknown payload source: {source_id}'}
    return _payload_source_entry(spec)


def list_payload_sources() -> Dict:
    """Aggregate every registered payload library for the dashboard."""
    sources = []
    for spec in _all_payload_source_specs():
        try:
            sources.append(_payload_source_entry(spec))
        except Exception as e:
            logger.error(f"Error listing payload source {spec['id']}: {e}")
            sources.append({
                'id': spec['id'], 'name': spec['name'], 'short': spec['short'],
                'repo_url': spec.get('repo_url', ''), 'prefix': spec.get('prefix', ''),
                'trust': spec.get('trust', 'untrusted'),
                'forge': _payload_source_forge(spec),
                'custom': bool(spec.get('custom')),
                'available': False, 'root': None, 'payloads': [],
                'count': 0, 'compatible': 0, 'error': str(e),
            })
    payloads = [p for s in sources for p in s.get('payloads', [])]
    return {
        'sources': sources,
        'payloads': payloads,
        'count': len(payloads),
        'compatible': sum(1 for p in payloads if p.get('compat') == 'ok'),
        'available_sources': sum(1 for s in sources if s.get('available')),
    }


def _resolve_registered_payload(spec, rel):
    """Resolve one payload from a non-Hak5 library source safely."""
    if not isinstance(rel, str) or not rel.strip():
        return {'error': 'Invalid payload path'}
    root = payload_source_dir(spec['id'])
    if not root:
        return {'error': f"{spec['name']} library not found"}
    try:
        root = root.resolve()
        rel_clean = Path(rel)
        if rel_clean.is_absolute() or '..' in rel_clean.parts:
            return {'error': 'Invalid payload path'}
        if spec['layout'] == 'flat':
            src = (root / rel_clean).resolve()
            try:
                rel_inside = src.relative_to(root)
            except ValueError:
                return {'error': 'Invalid payload path'}
            if not src.is_file() or src.suffix.lower() != '.txt' or src.name.lower().startswith('readme'):
                return {'error': f"{spec['name']} payload not found: {rel}"}
            stem_parts = rel_inside.with_suffix('').parts
            if len(stem_parts) >= 2:
                category = stem_parts[0]
                name_parts = stem_parts[1:]
            else:
                category = 'general'
                name_parts = stem_parts
            rel_key = rel_inside.as_posix()
            label = '/'.join(name_parts)
            name = name_parts[-1] if name_parts else src.stem
            extra_files = []
        else:
            src = (root / rel_clean / 'payload.txt').resolve()
            try:
                rel_dir = src.parent.relative_to(root)
            except ValueError:
                return {'error': 'Invalid payload path'}
            if not src.is_file():
                return {'error': f"{spec['name']} payload not found: {rel}"}
            parts = rel_dir.parts
            if not parts:
                return {'error': 'Invalid payload path'}
            rel_key = rel_dir.as_posix()
            if len(parts) >= 2:
                category = parts[0]
                name_parts = parts[1:]
            else:
                category = 'general'
                name_parts = parts
            label = '/'.join(name_parts)
            name = name_parts[-1]
            extra_files = _payload_extra_files(src.parent)
    except (OSError, ValueError):
        return {'error': 'Invalid payload path'}

    dst_name = _payload_install_name(
        spec['prefix'], name_parts, f"{spec['id']}:{rel_key}")
    if not dst_name:
        return {'error': 'Invalid payload name'}
    header = (f"REM Installed from the {spec['name']} payload library: "
              f"{rel_key}\n")
    return {
        'src': src,
        'root': root,
        'rel_key': rel_key,
        'category': category,
        'label': label,
        'name': name,
        'name_parts': name_parts,
        'dst_name': dst_name,
        'extra_files': extra_files,
        'header': header,
    }



def install_payload_from_source(source_id, rel, params=None, companions=None) -> Dict:
    """Copy one payload from a registered source into files/rubber-ducky/."""
    spec = _payload_source_spec(source_id)
    if not spec:
        return {'success': False, 'error': f'Unknown payload source: {source_id}'}
    if (spec['layout'] == 'hak5' and spec['id'] == 'hak5'
            and not spec.get('custom') and not spec.get('local_path')
            and not spec.get('subpath')):
        result = install_hak5_payload(rel, params=params, companions=companions)
        result['source'] = 'hak5'
        return result

    res = _resolve_registered_payload(spec, rel)
    if res.get('error'):
        return {'success': False, 'error': res['error']}
    src = res['src']
    dst_name = res['dst_name']
    try:
        body = src.read_text(encoding='utf-8', errors='replace')
        description = _payload_description(src)
        target_os = _payload_target_os(
            res['category'], res['label'], description, body)
        repo = _payload_source_repo_dir(spec)
        git_info = _payload_source_git_info(repo)
        meta = _payload_metadata_for_file(
            src, spec['id'], res['category'], res['label'], description,
            rel_key=res['rel_key'], root=res['root'], target_os=target_os,
            source_commit=git_info.get('commit', ''))
        prep = _install_render_stage(body, src.parent, dst_name, res['header'],
                                     meta, params=params, companions=companions)
        if not prep.get('ok'):
            return {'success': False, 'error': prep.get('error', 'Install failed'),
                    'errors': prep.get('errors', []),
                    'missing': prep.get('missing', []),
                    'parameters': prep.get('parameters')}
        DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
        (DEFAULT_SCRIPTS_DIR / dst_name).write_text(
            prep['written'], encoding='utf-8')
        compat = (_hak5_compat(src)['compat'] if prep['written'] == res['header'] + body
                  else _compat_for_text(prep['written'])['compat'])
        _record_payload_install(dst_name, spec['id'], res['rel_key'], meta,
                                script_revision(prep['written']),
                                meta.get('content_hash', ''),
                                parameters=meta.get('parameters'),
                                companions=prep.get('companions_installed', []),
                                rendered=prep.get('rendered', False))
        return {'success': True, 'name': dst_name,
                'compat': compat,
                'source': spec['id'],
                'rendered': prep.get('rendered', False),
                'parameters_used': prep.get('parameters_used', []),
                'companions_installed': prep.get('companions_installed', []),
                'bundle_dir': prep.get('bundle_dir', ''),
                'content_hash': meta.get('content_hash', '')}
    except Exception as e:
        logger.error(f"Error installing payload {rel} from {spec['id']}: {e}")
        return {'success': False, 'error': str(e)}



def _local_payload_details(source_id: str, rel) -> Dict:
    """Details/preview for a bundled or RagnarScripts payload."""
    base = _safe_script_name(rel)
    if not base or base != str(rel or '').strip():
        return {'success': False, 'error': 'Invalid payload path'}
    if source_id == 'bundled':
        root = DEFAULT_LIBRARY_DIR
        meta = {'source': 'bundled', 'source_name': 'Bundled with Ragnar',
                'source_short': 'Bundled', 'category': 'bundled',
                'repo_url': '', 'trust': 'trusted'}
        missing = f'Not in library: {base}'
        commit = ''
    else:
        repo = _ragnar_scripts_repo()
        if not repo:
            return {'success': False, 'error': 'RagnarScripts repo not found'}
        root = repo / RAGNAR_SCRIPTS_SUBDIR
        meta = {'source': 'ragnar', 'source_name': 'RagnarScripts',
                'source_short': 'RagnarScripts', 'category': 'ragnar',
                'repo_url': '', 'trust': 'curated'}
        missing = f'Not in RagnarScripts: {base}'
        commit = _payload_source_git_info(repo).get('commit', '')
    src = root / base
    if not src.is_file():
        return {'success': False, 'error': missing}
    try:
        content = src.read_text(encoding='utf-8', errors='replace')
    except OSError as e:
        return {'success': False, 'error': str(e)}
    description = _payload_description(src)
    info = _hak5_compat(src)
    target_os = _payload_target_os(meta['category'], base, description, content)
    payload_meta = _payload_metadata_for_file(
        src, meta['source'], meta['category'], base, description,
        rel_key=base, root=root, target_os=target_os, source_commit=commit)
    install_fields = _detail_install_fields(base, content, '')
    result = {
        'success': True,
        'rel': base,
        'name': base,
        'label': base,
        'install_name': base,
        'description': description,
        'size': src.stat().st_size,
        'content': content,
        'extra_files': [],
        'target_os': target_os,
        **meta,
        **info,
        **payload_meta,
        **install_fields,
    }
    return _annotate_payload_pin(source_id, result)



def get_payload_source_details(source_id, rel) -> Dict:
    """Return full script text + metadata for the Payloads preview drawer."""
    sid = str(source_id or '').strip().lower()
    if sid in ('bundled', 'ragnar'):
        return _local_payload_details(sid, rel)
    spec = _payload_source_spec(sid)
    if not spec:
        return {'success': False,
                'error': f'Unknown payload source: {source_id}'}
    if (spec['layout'] == 'hak5' and sid == 'hak5'
            and not spec.get('custom') and not spec.get('local_path')
            and not spec.get('subpath')):
        res = _resolve_hak5_payload(rel)
    else:
        res = _resolve_registered_payload(spec, rel)
    if res.get('error'):
        return {'success': False, 'error': res['error']}
    try:
        src = res['src']
        content = src.read_text(encoding='utf-8', errors='replace')
        description = _payload_description(src)
        info = _hak5_compat(src)
        target_os = _payload_target_os(
            res['category'], res['label'], description, content)
        repo = _payload_source_repo_dir(spec)
        git_info = _payload_source_git_info(repo)
        payload_meta = _payload_metadata_for_file(
            src, sid, res['category'], res['label'], description,
            rel_key=res['rel_key'], root=res['root'], target_os=target_os,
            source_commit=git_info.get('commit', ''))
        install_fields = _detail_install_fields(
            res['dst_name'], content, res['header'])
        result = {
            'success': True,
            'source': sid,
            'source_name': spec['name'],
            'source_short': spec['short'],
            'repo_url': spec['repo_url'],
            'trust': spec.get('trust', 'untrusted'),
            'forge': _payload_source_forge(spec),
            'rel': res['rel_key'],
            'name': res['name'],
            'label': res['label'],
            'category': res['category'],
            'description': description,
            'size': src.stat().st_size,
            'content': content,
            'install_name': res['dst_name'],
            'extra_files': res['extra_files'],
            'target_os': target_os,
            **info,
            **payload_meta,
            **install_fields,
        }
        return _annotate_payload_pin(sid, result)
    except Exception as e:
        logger.error(f"Error reading payload {rel} from {sid}: {e}")
        return {'success': False, 'error': str(e)}


def _run_git(args, cwd, timeout):
    """Run git non-interactively (safe.directory=* survives user mismatch)."""
    return subprocess.run(
        ['git', '-c', 'safe.directory=*'] + list(args),
        cwd=str(cwd), timeout=timeout, capture_output=True, text=True,
        env=dict(os.environ, GIT_TERMINAL_PROMPT='0'),
    )


def _payload_clone_target(spec) -> Path:
    env = os.environ.get(spec['env'])
    if env:
        return Path(env).expanduser()
    if spec['layout'] == 'hak5':
        return Path(__file__).resolve().parent.parent.parent / spec['clone_dir']
    return Path(__file__).resolve().parent.parent.parent / spec['clone_dir']



def _source_hash_map(spec, root=None) -> Dict[str, str]:
    """Map every payload rel key in a source root to its SHA-256 content hash."""
    root = Path(root) if root is not None else payload_source_dir(spec['id'])
    if not root or not Path(root).is_dir():
        return {}
    root = Path(root)
    out = {}
    try:
        if spec.get('layout') == 'flat':
            entries = sorted(root.rglob('*.txt'))
        else:
            entries = sorted(root.rglob('payload.txt'))
    except OSError:
        return {}
    for src in entries:
        try:
            rel_path = src.relative_to(root)
            if any(part.startswith('.') for part in rel_path.parts):
                continue
            if spec.get('layout') == 'flat':
                if src.name.lower().startswith('readme'):
                    continue
                key = rel_path.as_posix()
            else:
                if not rel_path.parts:
                    continue
                key = rel_path.parent.as_posix()
            out[key] = hashlib.sha256(
                src.read_bytes()).hexdigest()
        except OSError:
            continue
    return out


def _source_diff(before: Dict[str, str], after: Dict[str, str]) -> Dict:
    before = before or {}
    after = after or {}
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in (set(before) & set(after))
                     if before[k] != after[k])
    return {
        'added': added, 'removed': removed, 'changed': changed,
        'before_count': len(before), 'after_count': len(after),
        'unchanged': not (added or removed or changed),
    }



def _sync_one_payload_source(spec, timeout=45):
    if spec.get('local_path'):
        root = payload_source_dir(spec['id'])
        return {'source': spec['id'], 'ok': True,
                'dir': str(Path(spec['local_path'])),
                'action': 'local', 'changed': False,
                'diff': _source_diff({}, {})}
    repo = _payload_source_repo_dir(spec)
    pinned = str(spec.get('pinned_commit') or '').strip()
    branch = str(spec.get('branch') or '').strip()
    if repo:
        if not (repo / '.git').exists():
            return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                    'action': 'skip',
                    'error': 'folder exists but is not a git checkout'}
        try:
            before = _source_hash_map(
                spec, _payload_scan_root(spec, repo))
            strategy = 'ff-only'
            out = ''
            if pinned:
                strategy = 'pinned'
                r = _run_git(['fetch', '--depth', '1', 'origin', pinned],
                             repo, timeout)
                if r.returncode != 0:
                    return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                            'action': 'pull', 'strategy': strategy,
                            'error': (r.stderr or r.stdout).strip()[:300]}
                r = _run_git(['checkout', '--detach', pinned], repo, timeout)
                if r.returncode != 0:
                    return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                            'action': 'pull', 'strategy': strategy,
                            'error': (r.stderr or r.stdout).strip()[:300]}
            elif branch:
                strategy = 'branch'
                r = _run_git(['fetch', 'origin', branch], repo, timeout)
                if r.returncode != 0:
                    return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                            'action': 'pull', 'strategy': strategy,
                            'error': (r.stderr or r.stdout).strip()[:300]}
                r = _run_git(['checkout', branch], repo, timeout)
                if r.returncode != 0:
                    return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                            'action': 'pull', 'strategy': strategy,
                            'error': (r.stderr or r.stdout).strip()[:300]}
                r = _run_git(['pull', '--ff-only', 'origin', branch],
                             repo, timeout)
                if r.returncode != 0:
                    return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                            'action': 'pull', 'strategy': strategy,
                            'error': (r.stderr or r.stdout).strip()[:300]}
                out = r.stdout or ''
            else:
                r = _run_git(['pull', '--ff-only'], repo, timeout)
                if r.returncode != 0:
                    return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                            'action': 'pull', 'strategy': strategy,
                            'error': (r.stderr or r.stdout).strip()[:300]}
                out = r.stdout or ''
            after = _source_hash_map(spec, _payload_scan_root(spec, repo))
            diff = _source_diff(before, after)
            changed = not diff['unchanged']
            if not pinned and not branch:
                changed = 'up to date' not in out.lower()
            return {'source': spec['id'], 'ok': True, 'dir': str(repo),
                    'action': 'pull', 'strategy': strategy,
                    'changed': changed, 'diff': diff}
        except subprocess.TimeoutExpired:
            return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                    'action': 'pull', 'error': f'git timed out after {timeout}s'}
        except FileNotFoundError:
            return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                    'action': 'pull', 'error': 'git not installed'}
        except Exception as e:
            return {'source': spec['id'], 'ok': False, 'dir': str(repo),
                    'action': 'pull', 'error': str(e)}

    target = _payload_clone_target(spec)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        return {'source': spec['id'], 'ok': False, 'dir': str(target),
                'action': 'clone', 'error': str(e)}
    try:
        # Shallow clone keeps initial sync small; a later pull still updates.
        args = ['clone', '--depth', '1']
        if branch:
            args += ['--branch', branch]
        args += [spec['repo_url'], str(target)]
        r = _run_git(args, target.parent, timeout)
        if r.returncode != 0:
            return {'source': spec['id'], 'ok': False, 'dir': str(target),
                    'action': 'clone',
                    'error': (r.stderr or r.stdout).strip()[:300]}
        if pinned:
            r = _run_git(['fetch', '--depth', '1', 'origin', pinned],
                         target, timeout)
            if r.returncode != 0:
                return {'source': spec['id'], 'ok': False, 'dir': str(target),
                        'action': 'clone', 'strategy': 'pinned',
                        'error': (r.stderr or r.stdout).strip()[:300]}
            r = _run_git(['checkout', '--detach', pinned], target, timeout)
            if r.returncode != 0:
                return {'source': spec['id'], 'ok': False, 'dir': str(target),
                        'action': 'clone', 'strategy': 'pinned',
                        'error': (r.stderr or r.stdout).strip()[:300]}
        after = {}
        try:
            if target.is_dir():
                after = _source_hash_map(
                    spec, _payload_scan_root(spec, target))
        except Exception:
            after = {}
        return {'source': spec['id'], 'ok': True, 'dir': str(target),
                'action': 'clone', 'changed': True,
                'strategy': 'pinned' if pinned else (
                    'branch' if branch else 'default'),
                'diff': _source_diff({}, after)}
    except subprocess.TimeoutExpired:
        return {'source': spec['id'], 'ok': False, 'dir': str(target),
                'action': 'clone', 'error': f'git timed out after {timeout}s'}
    except FileNotFoundError:
        return {'source': spec['id'], 'ok': False, 'dir': str(target),
                'action': 'clone', 'error': 'git not installed'}
    except Exception as e:
        return {'source': spec['id'], 'ok': False, 'dir': str(target),
                'action': 'clone', 'error': str(e)}



def sync_payload_sources(source=None, timeout=45, auto=False) -> Dict:
    """Clone missing / ``git pull`` existing payload libraries (best-effort).

    ``source`` limits the sync to one registry id. ``auto=True`` only touches
    small auto-clone libraries, trusted/curated sources, and checkouts that
    already exist, and is throttled so opening the dashboard repeatedly does
    not spawn git each time. Untrusted custom sources are never auto-synced.
    Each result carries a before/after payload hash diff.
    """
    timeout = max(5, min(int(timeout or 45), 120))
    results = []
    if source:
        spec = _payload_source_spec(source)
        if not spec:
            return {'ok': False, 'results': [],
                    'error': f'Unknown payload source: {source}'}
        specs = [spec]
    else:
        specs = _all_payload_source_specs()

    with _payload_sync_lock:
        now = time.monotonic()
        for spec in specs:
            if auto and spec.get('trust') == 'untrusted':
                continue
            if auto and not spec.get('auto_clone'):
                try:
                    if _payload_source_repo_dir(spec) is None:
                        continue
                except Exception:
                    continue
            if auto:
                cached = _payload_sync_last.get(spec['id'])
                if cached and (now - cached[0]) < PAYLOAD_SYNC_MIN_INTERVAL:
                    results.append(dict(cached[1], throttled=True))
                    continue
            try:
                status = _sync_one_payload_source(spec, timeout=timeout)
            except Exception as e:  # defensive: sync must never raise
                status = {'source': spec['id'], 'ok': False,
                          'action': 'error', 'error': str(e)}
            _payload_sync_last[spec['id']] = (now, status)
            results.append(status)
    return {
        'ok': bool(results) and all(r.get('ok') for r in results),
        'results': results,
        'count': len(results),
        'ok_count': sum(1 for r in results if r.get('ok')),
    }


def save_script(name: str, content: str) -> Dict:
    """Create or overwrite a script in the editable scripts folder."""
    base = _safe_script_name(name)
    if not base:
        return {'success': False, 'error': 'Name must be a .ducky or .txt file'}
    DEFAULT_SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        _atomic_write_text(DEFAULT_SCRIPTS_DIR / base, content or '')
        return {'success': True, 'name': base}
    except Exception as e:
        logger.error(f"Error saving script {base}: {e}")
        return {'success': False, 'error': str(e)}


def _atomic_write_text(path: Path, text: str):
    """Write ``text`` to ``path`` atomically (temp file + rename, 0600)."""
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix='.ducky-tmp-', suffix='.tmp')
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as out:
            out.write(text)
        os.chmod(tmp, 0o600)
        os.replace(str(tmp), str(path))
    finally:
        if tmp.exists():
            tmp.unlink()


# ---------------------------------------------------------------------------
# Payload workspace: editor-grade storage for .ducky scripts.
#
# Adapted from CaptainOops/Ragnar's Toolkit payload workspace (per-network
# Python payloads there): a script is loaded with a content revision (its
# SHA-256), saves are refused when the file changed underneath the editor,
# writes are atomic and symlink-safe, and every real run leaves a snapshot
# plus metadata so history shows exactly what executed. ``check_script_source``
# adds what a Python workspace cannot have: a hardware-free simulation of the
# interpreter, so a dry run reports the keystrokes and duration a real run
# would produce.
# ---------------------------------------------------------------------------

WORKSPACE_MAX_SOURCE = 65536
WORKSPACE_MAX_FILES = 200
RUN_HISTORY_KEEP = 100

RUNS_DIR = Path(__file__).resolve().parent.parent / 'data' / 'rubber_ducky_runs'


def script_revision(source: str) -> str:
    """Content hash identifying one exact version of a script."""
    return hashlib.sha256((source or '').encode('utf-8')).hexdigest()


_SIM_KEYBOARD_EVENT_TYPES = frozenset({
    'string', 'key', 'key_with_modifier', 'hold', 'release',
})
_SIM_MOUSE_EVENT_TYPES = frozenset({
    'mouse_move', 'mouse_click', 'mouse_scroll', 'mouse_button',
})


def summarize_simulation_events(events) -> Dict:
    """Count keyboard vs mouse activity in a dry-run event stream.

    The dry-run check is hardware-free; this summary lets the UI tell the
    operator what a payload will drive (keyboard only vs keyboard + mouse) and
    warn when MOUSE_* commands need a companion mouse HID gadget.
    """
    counts: Dict[str, int] = {}
    for event in events or []:
        if not isinstance(event, dict):
            continue
        kind = str(event.get('type') or '')
        counts[kind] = counts.get(kind, 0) + 1
    keyboard_events = sum(counts.get(k, 0) for k in _SIM_KEYBOARD_EVENT_TYPES)
    mouse_events = sum(counts.get(k, 0) for k in _SIM_MOUSE_EVENT_TYPES)
    return {
        'keyboard_events': keyboard_events,
        'keyboard_keys': (counts.get('key', 0)
                          + counts.get('key_with_modifier', 0)
                          + counts.get('hold', 0)
                          + counts.get('release', 0)),
        'mouse_events': mouse_events,
        'mouse_moves': counts.get('mouse_move', 0),
        'mouse_clicks': counts.get('mouse_click', 0),
        'mouse_scrolls': counts.get('mouse_scroll', 0),
        'mouse_buttons': counts.get('mouse_button', 0),
        'unmapped_chars': counts.get('unmapped', 0),
        'uses_keyboard': keyboard_events > 0,
        'uses_mouse': mouse_events > 0,
    }


def check_script_source(source) -> Dict:
    """Parse and dry-run ``source``; never touches a HID device."""
    if not isinstance(source, str) or not source.strip():
        return {'success': False,
                'errors': ['Enter DuckyScript source to check.'],
                'warnings': [], 'command_count': 0}
    if len(source.encode('utf-8')) > WORKSPACE_MAX_SOURCE:
        return {'success': False,
                'errors': [f'Source exceeds {WORKSPACE_MAX_SOURCE // 1024} KiB.'],
                'warnings': [], 'command_count': 0}
    duck = RubberDuckyScript()
    ok = duck.parse_ducky_format(source)
    result = {
        'success': ok,
        'errors': list(duck.errors),
        'warnings': list(duck.warnings),
        'command_count': len(duck.commands),
        'default_delay': duck.default_delay,
    }
    if ok:
        simulation = duck.simulate()
        result['simulation'] = simulation
        summary = dict(simulation.get('summary')
                       or summarize_simulation_events(simulation.get('events')))
        # typed_chars is the authoritative count for the whole run; the event
        # stream is capped at 200 entries for the response.
        summary['typed_chars'] = int(simulation.get('typed_chars', 0) or 0)
        result['summary'] = summary
        result['uses_mouse'] = bool(summary.get('uses_mouse'))
        if not simulation['success']:
            result['success'] = False
            result['errors'] = ([simulation['error']] if simulation['error']
                                else list(duck.errors))
    return result


def _workspace_path(name: str, scripts_dir=None):
    """Resolve ``name`` inside the scripts folder, refusing symlinks."""
    base = _safe_script_name(name)
    if not base:
        raise ValueError('Name must be a .ducky or .txt file')
    root = Path(scripts_dir) if scripts_dir else DEFAULT_SCRIPTS_DIR
    if root.is_symlink():
        raise ValueError('Scripts directory must not be a symbolic link.')
    path = root / base
    if path.is_symlink():
        raise ValueError('Script files must not be symbolic links.')
    return root, path, base


def read_workspace_script(name: str, scripts_dir=None) -> Dict:
    """Read one workspace script with its revision, for the editor."""
    try:
        _root, path, base = _workspace_path(name, scripts_dir)
    except ValueError as e:
        return {'success': False, 'error': str(e), 'status': 400}
    if not path.is_file():
        return {'success': False, 'error': f'Script not found: {base}',
                'status': 404}
    try:
        if path.stat().st_size > WORKSPACE_MAX_SOURCE:
            return {'success': False,
                    'error': f'Script exceeds {WORKSPACE_MAX_SOURCE // 1024} KiB.',
                    'status': 400}
        source = path.read_text(encoding='utf-8', errors='replace')
    except OSError as e:
        return {'success': False, 'error': str(e), 'status': 400}
    return {'success': True, 'name': base, 'source': source,
            'revision': script_revision(source), 'size': path.stat().st_size,
            'modified': path.stat().st_mtime}


def save_workspace_script(name: str, source, revision=None,
                          scripts_dir=None) -> Dict:
    """Save a workspace script, refusing to clobber unseen changes.

    When the file already exists, ``revision`` must match the revision the
    caller loaded; ``None`` is only accepted for a brand-new file. This is
    the optimistic-concurrency check from CaptainOops's payload workspace,
    sized for scripts other tools (Files tab, git) may also edit.
    """
    if not isinstance(source, str) or not source.strip():
        return {'success': False, 'error': 'Enter DuckyScript source to save.',
                'status': 400}
    if len(source.encode('utf-8')) > WORKSPACE_MAX_SOURCE:
        return {'success': False,
                'error': f'Source exceeds {WORKSPACE_MAX_SOURCE // 1024} KiB.',
                'status': 400}
    try:
        root, path, base = _workspace_path(name, scripts_dir)
    except ValueError as e:
        return {'success': False, 'error': str(e), 'status': 400}
    try:
        root.mkdir(parents=True, exist_ok=True)
        # Re-check after mkdir: the folder itself may not be a symlink.
        if root.is_symlink() or path.is_symlink():
            return {'success': False,
                    'error': 'Script files must not be symbolic links.',
                    'status': 400}
        if path.exists():
            current = read_workspace_script(base, root)
            if revision != current.get('revision'):
                return {'success': False, 'status': 409,
                        'error': ('This script changed on disk since you '
                                  'loaded it. Reload before saving.'),
                        'revision': current.get('revision')}
        elif len(list(root.glob('*.ducky'))) >= WORKSPACE_MAX_FILES:
            return {'success': False, 'status': 400,
                    'error': f'The workspace already holds {WORKSPACE_MAX_FILES} scripts. '
                             'Remove one before adding another.'}
        _atomic_write_text(path, source)
    except OSError as e:
        logger.error(f"Error saving workspace script {base}: {e}")
        return {'success': False, 'error': str(e), 'status': 400}
    saved = read_workspace_script(base, root)
    saved['status'] = 200
    return saved


def delete_workspace_script(name: str, revision=None,
                            scripts_dir=None) -> Dict:
    """Delete a workspace script, guarded by its loaded revision."""
    try:
        _root, path, base = _workspace_path(name, scripts_dir)
    except ValueError as e:
        return {'success': False, 'error': str(e), 'status': 400}
    if not path.is_file():
        return {'success': False, 'error': f'Script not found: {base}',
                'status': 404}
    if revision is not None:
        current = read_workspace_script(base, _root)
        if revision != current.get('revision'):
            return {'success': False, 'status': 409,
                    'error': ('This script changed on disk since you loaded '
                              'it. Reload before deleting.'),
                    'revision': current.get('revision')}
    try:
        path.unlink()
    except OSError as e:
        return {'success': False, 'error': str(e), 'status': 400}
    return {'success': True, 'name': base, 'status': 200}



def record_run_snapshot(name: str, source: str, device: str, result: Dict,
                        runs_dir=None, armed: bool = False, risk=None,
                        engagement=None, parameters=None, extra=None) -> Dict:
    """Freeze the exact source that ran, with its outcome, as run history.

    The snapshot also records whether a high-risk payload was explicitly
    armed, the risk assessment, the active engagement profile and any
    parameter values used, so an engagement can be exported and audited later.
    """
    root = Path(runs_dir) if runs_dir else RUNS_DIR
    root.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime('%Y%m%dT%H%M%S') + f"-{now.microsecond // 1000:03d}"
    stem = re.sub(r'[^A-Za-z0-9._-]+', '_',
                  os.path.basename(name or 'script')).strip('._-') or 'script'
    source_name = f'{stamp}_{stem}'
    if risk is None:
        try:
            risk = installed_script_risk(name or stem, source)
        except Exception:
            risk = assess_payload_risk(source or '', name=name or stem)
    if engagement is None:
        try:
            engagement = get_engagement_profile()
        except Exception:
            engagement = {}
    risk_summary = {k: risk.get(k) for k in (
        'level', 'risk_level', 'high_risk', 'flags', 'risk_flags',
        'reasons', 'risk_reasons', 'mitre', 'mitre_tactics',
        'mitre_techniques', 'privileged', 'network', 'disk', 'destructive',
        'noisy', 'cleanup', 'preflight', 'source', 'rel',
        'metadata_source')} if isinstance(risk, dict) else {}
    meta = {
        'name': stem,
        'device': device,
        'revision': script_revision(source),
        'finished_at': now.isoformat(),
        'result': {k: result.get(k) for k in ('success', 'executed', 'total', 'error')},
        'armed': bool(armed),
        'risk': risk_summary,
        'risk_level': risk_summary.get('level', 'low'),
        'risk_flags': risk_summary.get('flags', []),
        'engagement': engagement if isinstance(engagement, dict) else {},
        'parameters': parameters if isinstance(parameters, dict) else {},
    }
    if isinstance(extra, dict):
        for key, val in extra.items():
            if key not in meta:
                meta[key] = val
    _atomic_write_text(root / (source_name + '.json'),
                       json.dumps(meta, indent=2) + '\n')
    (root / (source_name + '.ducky')).write_text(source or '', encoding='utf-8')
    try:
        snapshots = sorted(root.glob('*.json'), key=lambda p: p.stat().st_mtime)
        for stale in snapshots[:-RUN_HISTORY_KEEP]:
            stale.unlink(missing_ok=True)
            stale.with_suffix('.ducky').unlink(missing_ok=True)
    except Exception as e:  # pruning must never fail a completed run
        logger.warning(f"Run-history pruning failed: {e}")
    return {'snapshot': source_name + '.ducky', 'revision': meta['revision'],
            'recorded': meta['finished_at'], 'name': stem,
            'armed': meta['armed'], 'risk_level': meta['risk_level']}


def list_run_history(limit: int = 20, runs_dir=None) -> Dict:
    """Newest-first run metadata from :func:`record_run_snapshot`."""
    root = Path(runs_dir) if runs_dir else RUNS_DIR
    if not root.is_dir():
        return {'success': True, 'runs': []}
    try:
        limit = max(1, min(int(limit), 100))
    except (TypeError, ValueError):
        limit = 20
    runs = []
    for meta_path in sorted(root.glob('*.json'),
                            key=lambda p: p.stat().st_mtime, reverse=True)[:limit]:
        try:
            runs.append(json.loads(meta_path.read_text(encoding='utf-8')))
        except Exception:
            continue
    return {'success': True, 'runs': runs}



def export_run_history(fmt: str = 'json', limit: int = 100,
                       runs_dir=None) -> Dict:
    """Export run-history snapshots as JSON or CSV with audit metadata."""
    fmt = str(fmt or 'json').strip().lower()
    if fmt not in ('json', 'csv'):
        return {'success': False, 'error': 'format must be json or csv'}
    try:
        limit = max(1, min(int(limit or 100), RUN_HISTORY_KEEP))
    except (TypeError, ValueError):
        limit = 100
    history = list_run_history(limit=limit, runs_dir=runs_dir)
    runs = history.get('runs', [])
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    if fmt == 'json':
        payload = {
            'success': True,
            'exported_at': datetime.now(timezone.utc).isoformat(),
            'engagement': get_engagement_profile(),
            'count': len(runs),
            'runs': runs,
        }
        return {
            'success': True,
            'format': 'json',
            'mimetype': 'application/json',
            'filename': f'ragnar-ducky-runs-{stamp}.json',
            'content': json.dumps(payload, indent=2) + '\n',
            'count': len(runs),
        }
    buf = io.StringIO()
    fieldnames = [
        'finished_at', 'name', 'device', 'revision', 'success', 'executed',
        'total', 'error', 'armed', 'risk_level', 'risk_flags', 'mitre_tactics',
        'mitre_techniques', 'source', 'engagement', 'authorization_ref',
        'operator', 'scope_notes', 'parameters',
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    for run in runs:
        eng = run.get('engagement') if isinstance(run.get('engagement'), dict) else {}
        risk = run.get('risk') if isinstance(run.get('risk'), dict) else {}
        res = run.get('result') if isinstance(run.get('result'), dict) else {}
        writer.writerow({
            'finished_at': run.get('finished_at', ''),
            'name': run.get('name', ''),
            'device': run.get('device', ''),
            'revision': run.get('revision', ''),
            'success': res.get('success', ''),
            'executed': res.get('executed', ''),
            'total': res.get('total', ''),
            'error': res.get('error') or '',
            'armed': run.get('armed', False),
            'risk_level': run.get('risk_level') or risk.get('level', ''),
            'risk_flags': ','.join(run.get('risk_flags') or risk.get('flags') or []),
            'mitre_tactics': ','.join(risk.get('mitre_tactics') or []),
            'mitre_techniques': ','.join(
                f"{t.get('id', '')} {t.get('name', '')}".strip()
                for t in (risk.get('mitre_techniques') or [])
                if isinstance(t, dict)),
            'source': (run.get('risk') or {}).get('source', ''),
            'engagement': eng.get('engagement', ''),
            'authorization_ref': eng.get('authorization_ref', ''),
            'operator': eng.get('operator', ''),
            'scope_notes': eng.get('scope_notes', ''),
            'parameters': json.dumps(
                run.get('parameters') if isinstance(run.get('parameters'), dict)
                else {}, sort_keys=True),
        })
    return {
        'success': True,
        'format': 'csv',
        'mimetype': 'text/csv',
        'filename': f'ragnar-ducky-runs-{stamp}.csv',
        'content': buf.getvalue(),
        'count': len(runs),
    }


def search_payload_bodies(query: str, source=None, limit: int = 200) -> Dict:
    """Full-text search across payload script bodies (and metadata/labels)."""
    query = str(query or '').strip()
    if len(query) < 2:
        return {'success': False,
                'error': 'Enter at least 2 characters to search.',
                'results': [], 'count': 0}
    try:
        limit = max(1, min(int(limit or 200), 500))
    except (TypeError, ValueError):
        limit = 200
    try:
        q_re = re.compile(re.escape(query), re.IGNORECASE)
    except re.error:
        return {'success': False, 'error': 'Invalid query', 'results': [],
                'count': 0}
    listing = list_payload_sources()
    sources = listing.get('sources', [])
    if source:
        sid = str(source).strip().lower()
        sources = [s for s in sources if s.get('id') == sid]
    # Include bundled and RagnarScripts collections.
    pseudo = []
    try:
        pseudo.append(('bundled', list_library()))
    except Exception:
        pass
    try:
        rs = list_ragnar_scripts()
        if rs.get('available'):
            pseudo.append(('ragnar', rs.get('scripts', [])))
    except Exception:
        pass
    results = []
    for src_id, payloads in pseudo:
        if source and str(source).strip().lower() != src_id and not any(
                s.get('id') == src_id for s in sources):
            if source:
                continue
        for p in payloads:
            if len(results) >= limit:
                break
            if q_re.search(p.get('description') or '') or q_re.search(
                    p.get('label') or '') or q_re.search(p.get('name') or ''):
                results.append({
                    'source': src_id,
                    'rel': p.get('rel', p.get('name', '')),
                    'name': p.get('name', ''),
                    'label': p.get('label', ''),
                    'category': p.get('category', ''),
                    'description': p.get('description', ''),
                    'install_name': p.get('install_name', ''),
                    'compat': p.get('compat', ''),
                    'risk_level': p.get('risk_level', 'low'),
                    'matched_in': 'metadata',
                    'line_number': None,
                    'match_line': (p.get('description') or p.get('label') or ''),
                    'source_short': p.get('source_short', src_id),
                    'trust': p.get('trust', 'trusted'),
                })
                continue
            try:
                detail = get_payload_source_details(src_id, p.get('rel', p.get('name', '')))
            except Exception:
                detail = {}
            content = detail.get('content') or ''
            m = q_re.search(content)
            if not m:
                continue
            start = content.rfind('\n', 0, m.start()) + 1
            end = content.find('\n', m.start())
            if end == -1:
                end = len(content)
            line_text = content[start:end].strip()
            results.append({
                'source': src_id,
                'rel': p.get('rel', p.get('name', '')),
                'name': p.get('name', ''),
                'label': p.get('label', ''),
                'category': p.get('category', ''),
                'description': p.get('description', ''),
                'install_name': p.get('install_name', ''),
                'compat': p.get('compat', ''),
                'risk_level': p.get('risk_level', 'low'),
                'matched_in': 'body',
                'line_number': content.count('\n', 0, m.start()) + 1,
                'match_line': line_text[:300],
                'source_short': p.get('source_short', src_id),
                'trust': p.get('trust', 'trusted'),
            })
    for s in sources:
        if len(results) >= limit:
            break
        sid = s.get('id')
        for p in s.get('payloads', []):
            if len(results) >= limit:
                break
            if q_re.search(p.get('description') or '') or q_re.search(
                    p.get('label') or '') or q_re.search(p.get('name') or ''):
                results.append({
                    'source': sid,
                    'rel': p.get('rel', ''),
                    'name': p.get('name', ''),
                    'label': p.get('label', ''),
                    'category': p.get('category', ''),
                    'description': p.get('description', ''),
                    'install_name': p.get('install_name', ''),
                    'compat': p.get('compat', ''),
                    'risk_level': p.get('risk_level', 'low'),
                    'matched_in': 'metadata',
                    'line_number': None,
                    'match_line': (p.get('description') or p.get('label') or ''),
                    'source_short': p.get('source_short', sid),
                    'trust': p.get('trust', s.get('trust', 'untrusted')),
                })
                continue
            try:
                detail = get_payload_source_details(sid, p.get('rel', ''))
            except Exception:
                detail = {}
            content = detail.get('content') or ''
            m = q_re.search(content)
            if not m:
                continue
            start = content.rfind('\n', 0, m.start()) + 1
            end = content.find('\n', m.start())
            if end == -1:
                end = len(content)
            line_text = content[start:end].strip()
            results.append({
                'source': sid,
                'rel': p.get('rel', ''),
                'name': p.get('name', ''),
                'label': p.get('label', ''),
                'category': p.get('category', ''),
                'description': p.get('description', ''),
                'install_name': p.get('install_name', ''),
                'compat': p.get('compat', ''),
                'risk_level': p.get('risk_level', 'low'),
                'matched_in': 'body',
                'line_number': content.count('\n', 0, m.start()) + 1,
                'match_line': line_text[:300],
                'source_short': p.get('source_short', sid),
                'trust': p.get('trust', s.get('trust', 'untrusted')),
            })
    return {'success': True, 'query': query, 'results': results,
            'count': len(results)}
