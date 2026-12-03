/*
 * kiosk_keyboard.js — Ragnar's on-screen keyboard for the kiosk (touchscreens, mouse-only screens).
 *
 * The OS keyboards never popped up by themselves in the kiosk: Chromium's full-screen window covers
 * matchbox-keyboard on X, and squeekboard only follows focus with Chromium's Wayland IME. This one
 * lives in the page, so it behaves the same on X and Wayland, with touch or a mouse.
 *
 * When: the kiosk wrapper opens Ragnar with ?kiosk=1 and, when a touchscreen or no physical keyboard
 * is found, &osk=1 (RAGNAR_KIOSK_OSK, scripts/ragnar_kiosk_run.sh). Both are remembered for the tab
 * (sessionStorage), so the keyboard survives in-app navigation and the login page. ?osk=0 turns it off.
 *
 * How: tapping a text field docks the keyboard at the bottom; it hides when focus leaves text fields or
 * on the ⌄ key. Keys never take focus (pointerdown is cancelled), so the caret stays in the field.
 * Text goes in with document.execCommand('insertText'/'delete'), which fires real input events and
 * respects maxlength; the web terminal (xterm.js) gets bytes through window.ragnarTerminalSend.
 *
 * Self-contained: no dependencies, no network, nothing runs unless enabled. window.RagnarOSK exposes
 * show/hide/enabled for debugging.
 */
(function () {
    'use strict';

    // ------------------------------------------------------------------ enable?
    var qs = new URLSearchParams(location.search);
    try {
        if (qs.get('kiosk') === '1') sessionStorage.setItem('ragnarKiosk', '1');
        if (qs.has('osk')) sessionStorage.setItem('ragnarOsk', qs.get('osk') === '0' ? '0' : '1');
    } catch (e) { /* storage disabled: fall back to the URL only */ }
    function stored(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } }
    var kiosk = qs.get('kiosk') === '1' || stored('ragnarKiosk') === '1';
    var osk = qs.has('osk') ? (qs.get('osk') === '0' ? '0' : '1') : stored('ragnarOsk');
    var touch = (navigator.maxTouchPoints || 0) > 0 ||
        (window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
    var enabled = osk === '1' || (kiosk && osk !== '0' && touch);
    window.RagnarOSK = { enabled: enabled, show: function () {}, hide: function () {} };
    if (!enabled) return;

    // ------------------------------------------------------------------ layouts
    // Swedish-friendly QWERTY (å ä ö), a number row, and two symbol layers. Special keys are {name}.
    var LAYERS = {
        abc: [
            ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'],
            ['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', 'å'],
            ['a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'ö', 'ä'],
            ['{shift}', 'z', 'x', 'c', 'v', 'b', 'n', 'm', '-', '{bksp}'],
            ['{sym}', '{ctrl}', '{tab}', '{space}', '{left}', '{right}', '{enter}', '{hide}']
        ],
        sym: [
            ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'],
            ['!', '@', '#', '$', '%', '^', '&', '*', '(', ')'],
            ['-', '_', '=', '+', '[', ']', '{', '}', ';', ':', "'"],
            ['{sym2}', '"', '\\', '|', '/', '<', '>', '?', ',', '.', '{bksp}'],
            ['{abc}', '{ctrl}', '{esc}', '{space}', '{left}', '{right}', '{enter}', '{hide}']
        ],
        sym2: [
            ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0'],
            ['~', '`', '€', '£', '§', '°', '´', '¨', '½', '¤'],
            ['{up}', '{down}', '{home}', '{end}', '{pgup}', '{pgdn}', '{del}', '@', '.', ':'],
            ['{sym}', '.com', '.se', '://', 'www.', '192.168.', '{bksp}'],
            ['{abc}', '{ctrl}', '{esc}', '{space}', '{left}', '{right}', '{enter}', '{hide}']
        ]
    };
    var LABEL = {
        '{shift}': '⇧', '{bksp}': '⌫', '{enter}': '⏎', '{space}': ' ', '{tab}': 'Tab', '{esc}': 'Esc',
        '{left}': '←', '{right}': '→', '{up}': '↑', '{down}': '↓', '{home}': 'Home', '{end}': 'End',
        '{pgup}': 'PgUp', '{pgdn}': 'PgDn', '{del}': 'Del', '{ctrl}': 'Ctrl', '{hide}': '⌄',
        '{sym}': '?123', '{sym2}': '#+=', '{abc}': 'abc'
    };
    var WIDE = { '{space}': 4, '{shift}': 1.5, '{bksp}': 1.5, '{enter}': 1.5, '{sym}': 1.3, '{abc}': 1.3,
                 '{sym2}': 1.3, '.com': 1.3, '192.168.': 1.8, 'www.': 1.3 };
    // Terminal byte sequences (xterm defaults).
    var TERM_SEQ = {
        '{enter}': '\r', '{bksp}': '\x7f', '{tab}': '\t', '{esc}': '\x1b',
        '{left}': '\x1b[D', '{right}': '\x1b[C', '{up}': '\x1b[A', '{down}': '\x1b[B',
        '{home}': '\x1b[H', '{end}': '\x1b[F', '{pgup}': '\x1b[5~', '{pgdn}': '\x1b[6~', '{del}': '\x1b[3~'
    };

    // ------------------------------------------------------------------ state
    var layer = 'abc', shift = false, caps = false, ctrl = false, lastShiftAt = 0;
    var target = null, root = null, repeatTimer = null, visible = false;

    function isTerminal(el) { return !!(el && el.classList && el.classList.contains('xterm-helper-textarea')); }
    function isEditable(el) {
        if (!el || el.disabled || el.readOnly) return false;
        if (isTerminal(el)) return true;
        if (el.isContentEditable) return true;
        if (el.tagName === 'TEXTAREA') return true;
        if (el.tagName !== 'INPUT') return false;
        var t = (el.getAttribute('type') || 'text').toLowerCase();
        return ['text', 'password', 'search', 'email', 'url', 'tel', 'number'].indexOf(t) !== -1;
    }

    // ------------------------------------------------------------------ DOM
    function css() {
        var st = document.createElement('style');
        st.textContent = [
            '#rk-osk{position:fixed;left:0;right:0;bottom:0;z-index:2147483000;background:#0b1220;',
            'border-top:1px solid #334155;padding:6px 6px calc(6px + env(safe-area-inset-bottom));',
            'box-shadow:0 -8px 24px rgba(0,0,0,.45);touch-action:manipulation;user-select:none;',
            '-webkit-user-select:none;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;',
            'transform:translateY(105%);transition:transform .14s ease-out}',
            '#rk-osk.rk-on{transform:none}',
            '#rk-osk .rk-row{display:flex;gap:5px;margin:0 auto 5px;max-width:1100px}',
            '#rk-osk .rk-row:last-child{margin-bottom:0}',
            '#rk-osk .rk-k{flex:1 1 0;min-width:0;height:clamp(38px,6.2vh,58px);border:0;border-radius:7px;',
            'background:#1e293b;color:#e2e8f0;font-size:clamp(15px,2.2vh,22px);line-height:1;cursor:pointer;',
            'display:flex;align-items:center;justify-content:center;padding:0;overflow:hidden;white-space:nowrap}',
            '#rk-osk .rk-k.rk-fn{background:#334155;font-size:clamp(12px,1.8vh,17px)}',
            '#rk-osk .rk-k.rk-act{background:#0e7490;color:#fff}',
            '#rk-osk .rk-k.rk-down{background:#475569}',
            '#rk-osk .rk-k.rk-on{background:#0891b2;color:#fff}',
            '#rk-osk .rk-k.rk-lock{background:#06b6d4;color:#0b1220}',
            // Short screens (3.5" 480x320 TFTs): drop the letters layer's number row (numbers stay on ?123)
            // and use smaller keys, so the whole keyboard fits in about half the screen.
            '@media (max-height:420px){#rk-osk .rk-row.rk-num{display:none}',
            '#rk-osk .rk-k{height:34px;font-size:16px}#rk-osk .rk-row{gap:4px;margin-bottom:4px}',
            '#rk-osk{padding:4px 4px calc(4px + env(safe-area-inset-bottom))}}'
        ].join('');
        document.head.appendChild(st);
    }

    function keyText(k) {
        if (k.charAt(0) === '{' && k.length > 1) return LABEL[k] || k;
        if (layer === 'abc' && (shift || caps) && k.length === 1) return k.toUpperCase();
        return k;
    }

    function render() {
        if (!root) return;
        root.innerHTML = '';
        LAYERS[layer].forEach(function (row, ri) {
            var r = document.createElement('div');
            r.className = 'rk-row' + (layer === 'abc' && ri === 0 ? ' rk-num' : '');
            row.forEach(function (k) {
                var b = document.createElement('button');
                b.type = 'button';
                b.tabIndex = -1;
                b.className = 'rk-k';
                b.setAttribute('data-k', k);
                var special = k.charAt(0) === '{' && k.length > 1;
                if (special) b.classList.add('rk-fn');
                if (k === '{enter}') b.classList.add('rk-act');
                if (k === '{shift}' && caps) b.classList.add('rk-lock');
                else if (k === '{shift}' && shift) b.classList.add('rk-on');
                if (k === '{ctrl}' && ctrl) b.classList.add('rk-on');
                b.style.flexGrow = String(WIDE[k] || 1);
                b.textContent = keyText(k);
                b.setAttribute('aria-label', k === '{space}' ? 'space' : keyText(k));
                r.appendChild(b);
            });
            root.appendChild(r);
        });
    }

    function build() {
        css();
        root = document.createElement('div');
        root.id = 'rk-osk';
        root.setAttribute('role', 'group');
        root.setAttribute('aria-label', 'On-screen keyboard');
        // Keys must never take focus from the field being typed into.
        root.addEventListener('pointerdown', onPointerDown);
        root.addEventListener('pointerup', stopRepeat);
        root.addEventListener('pointercancel', stopRepeat);
        root.addEventListener('pointerleave', stopRepeat);
        root.addEventListener('mousedown', function (e) { e.preventDefault(); });
        root.addEventListener('contextmenu', function (e) { e.preventDefault(); });
        document.body.appendChild(root);
        render();
    }

    // ------------------------------------------------------------------ show / hide
    function show(el) {
        if (el) target = el;
        if (!root) build();
        if (!visible) {
            visible = true;
            root.classList.add('rk-on');
            document.body.style.paddingBottom = root.offsetHeight + 'px';
        }
        if (target && !isTerminal(target) && target.scrollIntoView) {
            setTimeout(function () {
                try { target.scrollIntoView({ block: 'center', behavior: 'smooth' }); } catch (e) { /* old engines */ }
            }, 160);
        }
    }

    function hide() {
        stopRepeat();
        if (!root || !visible) return;
        visible = false;
        root.classList.remove('rk-on');
        document.body.style.paddingBottom = '';
    }
    window.RagnarOSK.show = function () { show(document.activeElement); };
    window.RagnarOSK.hide = hide;

    document.addEventListener('focusin', function (e) {
        if (isEditable(e.target)) show(e.target);
    }, true);
    document.addEventListener('focusout', function () {
        // Let focus settle (moving between fields must not flicker the keyboard).
        setTimeout(function () {
            var a = document.activeElement;
            if (isEditable(a)) { target = a; return; }
            hide();
        }, 120);
    }, true);
    // The terminal keeps focus on its hidden textarea; a tap on it re-shows a hidden keyboard.
    document.addEventListener('pointerup', function (e) {
        if (visible || !e.target || !e.target.closest) return;
        if (e.target.closest('.xterm') && isEditable(document.activeElement)) show(document.activeElement);
    }, true);

    // ------------------------------------------------------------------ typing
    function field() {
        var a = document.activeElement;
        if (isEditable(a)) return a;
        if (target && document.contains(target)) { try { target.focus({ preventScroll: true }); } catch (e) {} return target; }
        return null;
    }

    function insertText(el, text) {
        if (isTerminal(el)) { send(text); return; }
        if (document.execCommand && document.execCommand('insertText', false, text)) return;
        // Fallback (execCommand refused): splice the value and announce it.
        var s = el.selectionStart, e = el.selectionEnd;
        if (s == null) { el.value += text; } else { el.setRangeText(text, s, e, 'end'); }
        el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }));
    }

    function backspace(el, forward) {
        if (isTerminal(el)) { send(forward ? TERM_SEQ['{del}'] : TERM_SEQ['{bksp}']); return; }
        if (document.execCommand && document.execCommand(forward ? 'forwardDelete' : 'delete', false)) return;
        var s = el.selectionStart, e = el.selectionEnd, v = el.value || '';
        if (s == null) { el.value = v.slice(0, -1); }
        else if (s !== e) { el.setRangeText('', s, e, 'end'); }
        else if (!forward && s > 0) { el.setRangeText('', s - 1, s, 'end'); }
        else if (forward && s < v.length) { el.setRangeText('', s, s + 1, 'end'); }
        el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: forward ? 'deleteContentForward' : 'deleteContentBackward' }));
    }

    function send(bytes) {
        if (typeof window.ragnarTerminalSend === 'function') window.ragnarTerminalSend(bytes);
    }

    function keyEvent(el, key, code, keyCode) {
        var opts = { key: key, code: code, keyCode: keyCode, which: keyCode, bubbles: true, cancelable: true };
        var down = new KeyboardEvent('keydown', opts);
        var go = el.dispatchEvent(down);
        el.dispatchEvent(new KeyboardEvent('keyup', opts));
        return go && !down.defaultPrevented;
    }

    function enter(el) {
        if (isTerminal(el)) { send('\r'); return; }
        if (el.tagName === 'TEXTAREA' || el.isContentEditable) { insertText(el, '\n'); return; }
        // Many of Ragnar's fields act on keydown Enter; otherwise submit the field's form.
        if (keyEvent(el, 'Enter', 'Enter', 13) && el.form) {
            if (el.form.requestSubmit) el.form.requestSubmit(); else el.form.submit();
        }
    }

    function moveCaret(el, k) {
        if (isTerminal(el)) { send(TERM_SEQ[k]); return; }
        if (el.selectionStart == null) return;
        var v = el.value || '', s = el.selectionStart, e = el.selectionEnd, p;
        if (k === '{left}') p = s !== e ? s : Math.max(0, s - 1);
        else if (k === '{right}') p = s !== e ? e : Math.min(v.length, e + 1);
        else if (k === '{home}' || k === '{up}' || k === '{pgup}') p = 0;
        else p = v.length;
        el.setSelectionRange(p, p);
    }

    function nextField(el) {
        var all = Array.prototype.filter.call(document.querySelectorAll('input,textarea,[contenteditable="true"]'),
            function (x) { return isEditable(x) && x.offsetParent !== null; });
        var i = all.indexOf(el);
        if (i >= 0 && all.length > 1) all[(i + 1) % all.length].focus();
    }

    function press(k) {
        var el = field();
        if (k === '{hide}') { hide(); if (el && el.blur && !isTerminal(el)) el.blur(); return; }
        if (k === '{shift}') {
            var now = Date.now();
            if (caps) { caps = false; shift = false; }
            else if (shift && now - lastShiftAt < 400) { caps = true; shift = false; }   // double tap: caps lock
            else shift = !shift;
            lastShiftAt = now; render(); return;
        }
        if (k === '{ctrl}') { ctrl = !ctrl; render(); return; }
        if (k === '{sym}' || k === '{sym2}' || k === '{abc}') { layer = k.slice(1, -1); render(); return; }
        if (!el) return;
        if (k === '{bksp}') backspace(el, false);
        else if (k === '{del}') backspace(el, true);
        else if (k === '{enter}') enter(el);
        else if (k === '{space}') insertText(el, ' ');
        else if (k === '{tab}') { if (isTerminal(el)) send('\t'); else nextField(el); }
        else if (k === '{esc}') { if (isTerminal(el)) send('\x1b'); else keyEvent(el, 'Escape', 'Escape', 27); }
        else if (TERM_SEQ[k]) moveCaret(el, k);
        else {
            var ch = (layer === 'abc' && (shift || caps)) ? k.toUpperCase() : k;
            if (ctrl && isTerminal(el) && ch.length === 1 && /[a-z@\[\\\]^_]/i.test(ch)) {
                send(String.fromCharCode(ch.toUpperCase().charCodeAt(0) & 31));   // Ctrl+C -> \x03 …
            } else {
                insertText(el, ch);
            }
            if (shift && !caps) { shift = false; render(); }
        }
        if (ctrl && k !== '{ctrl}') { ctrl = false; render(); }
    }

    function stopRepeat() {
        if (repeatTimer) { clearTimeout(repeatTimer); clearInterval(repeatTimer); repeatTimer = null; }
        if (root) Array.prototype.forEach.call(root.querySelectorAll('.rk-down'), function (b) { b.classList.remove('rk-down'); });
    }

    function onPointerDown(e) {
        e.preventDefault();   // keep the caret in the field
        var b = e.target.closest && e.target.closest('.rk-k');
        if (!b) return;
        var k = b.getAttribute('data-k');
        stopRepeat();
        b.classList.add('rk-down');
        press(k);
        // Hold to repeat: backspace, delete and the arrows.
        if (k === '{bksp}' || k === '{del}' || k === '{left}' || k === '{right}') {
            repeatTimer = setTimeout(function () {
                repeatTimer = setInterval(function () { press(k); }, 60);
            }, 420);
        }
    }
})();
