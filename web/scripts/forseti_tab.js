/* Network -> Forseti tab.
 *
 * Draws what Forseti (pip package forseti-rf) measures: every access point's crystal error, the
 * carrier frequency offset its oscillator gives its signal. A MAC or BSSID can be copied; the crystal
 * can't. All numbers come from `forseti snapshot` through /api/forseti/* (forseti_tab.py); nothing is
 * simulated. Offsets are against this Ragnar's own receiver (the HackRF's clock).
 *
 * Public: window.ForsetiTab.show() / .hide(), called by showNetworkSubtab().
 */
(function () {
    'use strict';

    const SLOW = 20000;          // the phasor turns this many times slower than the real carrier offset
    const MINUS = '−';
    const C = {
        mine: '#22d3ee', other: '#a78bfa', poss: '#fbbf24', alert: '#fb7185', ok: '#34d399',
        text: '#e2e8f0', dim: '#8b9bb4', grid: 'rgba(148,163,184,0.10)', axis: 'rgba(148,163,184,0.35)',
    };
    const CMP_COLORS = ['#22d3ee', '#f472b6', '#a3e635', '#fbbf24'];
    const LEVEL_RANK = { possible: 1, likely: 2, confirmed: 3 };
    const SEV_LEVEL = { medium: 'possible', high: 'likely', critical: 'confirmed' };

    const S = {
        built: false, visible: false, root: null,
        status: null, snap: null, error: null, alerts: [], library: [],
        sel: null, filter: 'all', sort: 'ppm', zoom: false,
        compare: [], flash: {}, lastSeen: {},
        dom: { cur: null, target: null },
        timers: [], raf: 0, lastFrame: 0, hover: null,
        canvases: {}, kde: {}, still: false,
    };

    // ------------------------------------------------------------------------------------ helpers
    const $ = (sel, el) => (el || S.root).querySelector(sel);
    const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (ch) => (
        { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
    const sgn = (v, d) => (v < 0 ? MINUS : '+') + Math.abs(v).toFixed(d);
    const fmtPpm = (v, d = 4) => (v == null ? '—' : sgn(v, d) + ' ppm');
    const fmtHz = (hz) => {
        if (hz == null) return '—';
        const a = Math.abs(hz);
        if (a >= 1000) return (hz < 0 ? MINUS : '+') + (a / 1000).toFixed(a >= 1e5 ? 1 : 2) + ' kHz';
        return (hz < 0 ? MINUS : '+') + a.toFixed(0) + ' Hz';
    };
    const fmtPpb = (v, d = 1) => (v == null ? '—' : v.toFixed(d) + ' ppb');
    const fmtDur = (s) => {
        if (s == null) return '—';
        if (s < 90) return Math.round(s) + ' s';
        if (s < 5400) return Math.round(s / 60) + ' min';
        if (s < 172800) return (s / 3600).toFixed(1) + ' h';
        return (s / 86400).toFixed(1) + ' days';
    };
    const epoch = (iso) => (typeof iso === 'number' ? iso : iso ? Date.parse(iso) / 1000 : null);   // ISO text or epoch s
    const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const dateStr = (t) => new Date(t * 1000).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
    const keyOf = (r) => r.bssid + '|' + r.channel;
    // A twin carries the BSSID of a registered network, but it is never shown under that network's name.
    const nameOf = (r) => (r.enrolled && roleOf(r) !== 'twin' && r.enrolled.name) || r.ssid || 'hidden network';
    const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
    const median = (a) => { if (!a.length) return NaN; const s = a.slice().sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
    const pct = (a, p) => { if (!a.length) return NaN; const s = a.slice().sort((x, y) => x - y); return s[clamp(Math.round(p / 100 * (s.length - 1)), 0, s.length - 1)]; };
    const fetcher = (url, opts) => (typeof window.networkAwareFetch === 'function' ? window.networkAwareFetch(url, opts) : fetch(url, opts));

    async function api(url, opts) {
        const res = await fetcher(url, Object.assign({ credentials: 'same-origin' }, opts || {}));
        if (res.status === 401) { window.location.href = '/login'; throw new Error('login required'); }
        let body = null;
        try { body = await res.json(); } catch (e) { /* not JSON */ }
        if (!res.ok || (body && body.success === false)) throw new Error((body && body.error) || ('HTTP ' + res.status));
        return body;
    }
    const post = (url, data) => api(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data || {}) });

    function toast(msg, err) {
        const t = document.createElement('div');
        t.className = 'fz-toast' + (err ? ' err' : '');
        t.textContent = msg;
        document.body.appendChild(t);
        setTimeout(() => t.remove(), err ? 6000 : 3500);
    }

    function niceStep(span, n) {
        const raw = span / Math.max(1, n), p = Math.pow(10, Math.floor(Math.log10(raw)));
        const m = raw / p;
        return (m < 1.5 ? 1 : m < 3.5 ? 2 : m < 7.5 ? 5 : 10) * p;
    }
    function ticks(a, b, n) {
        const st = niceStep(b - a, n), out = [];
        for (let v = Math.ceil(a / st) * st; v <= b + st * 1e-9; v += st) out.push(Math.abs(v) < st * 1e-9 ? 0 : v);
        return { st, vals: out };
    }
    // Time ticks on round local minutes/hours.
    function timeTicks(t0, t1, n) {
        const steps = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400];
        const raw = (t1 - t0) / Math.max(1, n), st = steps.find((x) => x >= raw) || 86400;
        const tz = -new Date().getTimezoneOffset() * 60, out = [];
        for (let t = Math.ceil((t0 + tz) / st) * st - tz; t <= t1; t += st) out.push(t);
        return out;
    }
    const tickLabel = (v, st) => { const d = Math.max(0, -Math.floor(Math.log10(st) + 1e-9)); return (v < 0 ? MINUS : '') + Math.abs(v).toFixed(d); };

    // A quartz crystal: hexagonal prism with a pointed termination.
    function quartz(color, cls) {
        const id = 'fzq' + Math.random().toString(36).slice(2, 8);
        return `<svg class="${cls || 'fz-chip'}" viewBox="0 0 40 48" aria-hidden="true">
            <defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" stop-color="#fff" stop-opacity=".95"/><stop offset=".35" stop-color="${color}"/>
                <stop offset="1" stop-color="${color}" stop-opacity=".35"/></linearGradient></defs>
            <polygon points="20,1 31,11 31,37 20,47 9,37 9,11" fill="url(#${id})" stroke="${color}" stroke-width="1.2"/>
            <polyline points="9,11 20,17 31,11 M20,17 20,47" fill="none" stroke="#fff" stroke-opacity=".45" stroke-width=".9"/>
            <polygon points="20,1 31,11 20,17 9,11" fill="#fff" fill-opacity=".28"/></svg>`;
    }

    // ------------------------------------------------------------------------------- data shaping
    function radios() { return (S.snap && S.snap.radios) || []; }
    function thresholds() { return (S.snap && S.snap.thresholds) || { split_ppm: 0.1, history_tol_ppm: 0.1, enrolled_tol_ppm: 0.25 }; }
    function windowEnd() { return epoch(S.snap && S.snap.window && S.snap.window.to_utc) || Date.now() / 1000; }

    // Verdicts and alerts about the data on screen: Forseti's from inside the snapshot window, Watchtower's
    // from the last 24 h. Older ones are history; they are listed, but don't colour or badge a radio.
    function windowStart() { return epoch(S.snap && S.snap.window && S.snap.window.from_utc) || 0; }
    const currentVerdict = (v) => (epoch(v.ts_utc) || 0) >= windowStart();
    const currentAlert = (a) => (a.ts || 0) >= Date.now() / 1000 - 86400;
    // The strongest current verdict on a BSSID.
    function levelOf(bssid) {
        let lvl = null;
        const up = (l) => { if (l && (!lvl || LEVEL_RANK[l] > LEVEL_RANK[lvl])) lvl = l; };
        ((S.snap && S.snap.verdicts) || []).forEach((v) => { if (v.bssid === bssid && currentVerdict(v)) up(v.level); });
        S.alerts.forEach((a) => { if (a.target === bssid && currentAlert(a)) up(SEV_LEVEL[a.severity]); });
        return lvl;
    }
    // twin: a likely/confirmed verdict on its BSSID and not the registered crystal. victim: the
    // registered crystal of a BSSID that is being copied. possible: Forseti's weakest level.
    function roleOf(r) {
        const l = levelOf(r.bssid);
        if (l === 'likely' || l === 'confirmed') {
            const e = r.enrolled;
            if (e && e.delta_ppb != null && Math.abs(e.delta_ppb) <= thresholds().enrolled_tol_ppm * 1000) return 'victim';
            return 'twin';
        }
        if (l === 'possible') return 'possible';
        return r.enrolled ? 'mine' : 'other';
    }
    // Registered BSSID, but its crystal is now further from the registered value than Forseti allows against
    // a registration (before it has the radio's own history). Crystals drift slowly; that alone is not a twin.
    function mismatch(r) {
        const e = r.enrolled;
        return !!(e && e.delta_ppb != null && Math.abs(e.delta_ppb) > thresholds().enrolled_tol_ppm * 1000);
    }
    function colorOf(r) {
        const ro = roleOf(r);
        if (ro === 'twin') return C.alert;
        return (ro === 'victim' || r.enrolled) ? C.mine : C.other;
    }
    // Other BSSIDs on the same channel whose crystal reads the same within 20 ppb: one device sending
    // several networks (an AP's guest network, or an attack appliance's own network beside its twin).
    const SIBLING_PPM = 0.02;
    function siblingsOf(r) {
        return radios().filter((o) => o.bssid !== r.bssid && o.channel === r.channel && o.captures >= 3 && r.captures >= 3
            && Math.abs(o.ppm - r.ppm) <= SIBLING_PPM);
    }
    const hoursLabel = (h) => (h === 1 ? '1 hour' : h + ' hours');
    const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
    function rxLive() {
        const st = S.status, rx = S.snap && S.snap.receiver;
        if (!st || !rx || rx.stale_s == null) return false;
        // stale_s is the newest capture in the database: decoding lags 20-110 s behind the radio on a Pi 5 (and
        // more while it is hot), so only a long silence counts. Unplugged or stopped shows at once above.
        return st.hackrf_connected && st.services['forseti-monitor'] === 'active' && rx.stale_s < Math.max(300, 6 * (rx.period_s || 25));
    }

    // Kernel density of a radio's per-capture medians on a fixed ppm grid (cached per snapshot).
    function kdeOf(item) {
        const k = item._kdeKey || (item._kdeKey = (item.bssid || item.id) + '|' + (item.channel || '') + '|' + (item.history || []).length);
        if (S.kde[k]) return S.kde[k];
        const v = (item.history || []).map((h) => h[1]);
        if (!v.length) v.push(item.ppm);
        const sd = Math.max(1e-4, (pct(v, 84) - pct(v, 16)) / 2);
        const bw = Math.max(0.0015, 1.06 * sd * Math.pow(v.length, -0.2));
        const lo = Math.min(...v) - 4 * bw, hi = Math.max(...v) + 4 * bw, n = 160;
        const ys = new Float32Array(n);
        let mx = 0;
        for (let i = 0; i < n; i++) {
            const x = lo + (hi - lo) * i / (n - 1);
            let s = 0;
            for (let j = 0; j < v.length; j++) { const z = (x - v[j]) / bw; s += Math.exp(-0.5 * z * z); }
            ys[i] = s; if (s > mx) mx = s;
        }
        for (let i = 0; i < n; i++) ys[i] /= mx || 1;
        return (S.kde[k] = { lo, hi, ys, bw });
    }

    // ------------------------------------------------------------------------------------- canvas
    function canvas(id) {
        const el = document.getElementById(id);
        if (!el) return null;
        let c = S.canvases[id];
        if (!c || c.el !== el) {
            if (c && c.ro) c.ro.disconnect();
            c = S.canvases[id] = { el, ctx: el.getContext('2d'), w: 0, h: 0, dpr: 1 };
            if (window.ResizeObserver) { c.ro = new ResizeObserver(() => { fit(c); redrawStatic(); }); c.ro.observe(el); }
        }
        fit(c);
        return c;
    }
    function fit(c) {
        const r = c.el.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
        const w = Math.max(10, Math.round(r.width)), h = Math.max(10, Math.round(r.height));
        if (c.w !== w || c.h !== h || c.dpr !== dpr) {
            c.w = w; c.h = h; c.dpr = dpr;
            c.el.width = w * dpr; c.el.height = h * dpr;
        }
        c.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    function text(ctx, s, x, y, color, size, align, base, font) {
        ctx.fillStyle = color; ctx.font = `${size || 11}px ${font || 'ui-sans-serif, system-ui, sans-serif'}`;
        ctx.textAlign = align || 'left'; ctx.textBaseline = base || 'alphabetic'; ctx.fillText(s, x, y);
    }
    const MONO = 'ui-monospace, Menlo, Consolas, monospace';
    // s shortened with … to fit maxW pixels at this size
    function fitText(ctx, s, maxW, size, font) {
        ctx.font = `${size || 11}px ${font || 'ui-sans-serif, system-ui, sans-serif'}`;
        if (ctx.measureText(s).width <= maxW) return s;
        let t = s;
        while (t.length > 1 && ctx.measureText(t + '…').width > maxW) t = t.slice(0, -1);
        return t + '…';
    }

    // ------------------------------------------------------------------------------------- build
    function build() {
        S.root = document.getElementById('forseti-root');
        if (!S.root) return false;
        S.still = (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches)
            || /[?&]kiosk=1\b/.test(window.location.search);   // the kiosk Pi decodes on the same CPU
        S.root.innerHTML = `
        <div class="fz${S.still ? ' fz-still' : ''}">
          <header class="fz-hero">
            <div class="fz-brand">${quartz('#22d3ee', 'fz-logo')}
              <div><h2>Forseti <span>crystal fingerprints</span></h2>
                <p class="fz-tag">You can clone a MAC address. <b>You can't clone a crystal.</b></p></div></div>
            <div class="fz-rx" id="fz-rx"></div>
          </header>
          <div id="fz-banner"></div>
          <section class="fz-panel">
            <div class="fz-panel-h"><div><h3>Crystal field</h3>
              <p>Every line is one access point, placed by how far its crystal is off. A copied network can
                 copy the name and the MAC address, but it shows up as a second line.</p></div>
              <div class="fz-seg"><button data-zoom="0" class="on">All radios</button><button data-zoom="1">Zoom on selected</button></div></div>
            <div class="fz-canvas-wrap"><canvas id="fz-field"></canvas><div class="fz-tip" id="fz-tip" hidden></div></div>
            <div class="fz-legend">
              <span><i style="background:${C.mine}"></i>registered as yours</span>
              <span><i style="background:${C.other}"></i>not registered</span>
              <span><i style="background:${C.alert}"></i>twin (Forseti: likely / confirmed)</span>
              <span><i style="background:${C.poss};border-radius:50%"></i>Forseti: possible</span>
              <span id="fz-scale"></span></div>
          </section>
          <div class="fz-grid">
            <section class="fz-panel">
              <div class="fz-filters">
                <div class="fz-seg" id="fz-filter"><button data-f="all" class="on">All</button><button data-f="mine">Yours</button>
                  <button data-f="other">Others</button><button data-f="alert">Alerts</button></div>
                <select id="fz-sort" aria-label="Sort"><option value="ppm">by offset</option><option value="snr">by signal</option>
                  <option value="name">by name</option><option value="steady">steadiest first</option></select></div>
              <div class="fz-radios" id="fz-radios"></div>
            </section>
            <section class="fz-panel" id="fz-detail"></section>
          </div>
          <section class="fz-panel" id="fz-compare" hidden></section>
          <section class="fz-panel">
            <div class="fz-panel-h"><div><h3>Saved fingerprints</h3>
              <p>Crystals you saved, to recognise later. The values are what Forseti measured at that moment.</p></div></div>
            <div id="fz-library"></div>
          </section>
          <details class="fz-panel fz-help"><summary>How to read this</summary><div class="body">
            <div><h4>The crystal</h4>Every radio derives its carrier from a quartz crystal, and no two are cut exactly alike.
              Each is off by a few parts per million (ppm). At 2.4 GHz, 1 ppm is 2.4 kHz, at 5 GHz about 5.2 kHz. Forseti measures that
              offset in every beacon an access point sends.</div>
            <div><h4>Why it catches evil twins</h4>A twin copies the network name, the MAC address (BSSID) and the security settings, so
              tools that look at identifiers see one network. It can't copy the crystal: the same BSSID shows up at a second offset.
              Forseti tells crystals apart from 0.1 ppm.</div>
            <div><h4>Against what?</h4>Offsets are measured against this Ragnar's receiver clock. Comparisons are exact within one
              receiver. Another receiver reads every radio shifted by its own small error, so saved fingerprints remember which receiver measured them.</div>
            <div><h4>Noise, jitter, spread</h4><b>Noise</b>: beacon to beacon inside one 2 s capture, the measurement's precision.
              <b>Jitter</b>: capture to capture, minutes apart. <b>Spread</b>: the middle 90% of the history window. Crystals drift with
              temperature and age, often by tenths of a ppm over a day, which is why Forseti compares an AP with its own recent past.</div>
            <div><h4>Measure, Register, Save</h4><b>Measure</b> makes the receiver dwell on one channel for 5 minutes (it only listens).
              <b>Register</b> tells Forseti a network is yours: copies of it, or its name from another radio, are then reported.
              Only register networks you own, while no twin is on the air. <b>Save</b> keeps a fingerprint to compare with later.</div>
            <div><h4>What a match means</h4>A saved crystal that lines up with a radio now is a strong lead that it's the same
              hardware, even under another MAC address. It isn't proof: other radios can sit close by chance, and crystals move.</div>
          </div></details>
          <div class="fz-tray" id="fz-tray" hidden></div>
          <div class="fz-modal" id="fz-modal" hidden><div class="fz-dialog" id="fz-dialog"></div></div>
        </div>`;
        S.root.addEventListener('click', onClick);
        $('#fz-sort').addEventListener('change', (e) => { S.sort = e.target.value; renderList(); });
        const field = document.getElementById('fz-field');
        field.addEventListener('mousemove', onFieldHover);
        field.addEventListener('mouseleave', () => { S.hover = null; $('#fz-tip').hidden = true; if (S.still) drawField(); });
        field.addEventListener('click', onFieldClick);
        $('#fz-modal').addEventListener('click', (e) => { if (e.target.id === 'fz-modal') closeModal(); });
        S.built = true;
        return true;
    }

    // ------------------------------------------------------------------------------------- data
    async function refresh(fresh) {
        const q = '/api/forseti/snapshot?hours=24&beacon_minutes=60' + (fresh ? '&fresh=1' : '');
        const [st, sn, wt] = await Promise.allSettled([api('/api/forseti/status'), api(q), api('/api/net/watchtower?limit=300')]);
        S.status = st.status === 'fulfilled' ? st.value : null;
        if (sn.status === 'fulfilled') {
            const old = S.snap;
            S.snap = sn.value.snapshot; S.error = null;
            if (old !== S.snap) S.kde = {};
            noteArrivals();
        } else {
            S.error = sn.reason && sn.reason.message;
        }
        S.alerts = wt.status === 'fulfilled' ? (wt.value.alerts || []).filter((a) => a.source === 'forseti') : [];
        if (!S.sel || !radios().some((r) => keyOf(r) === S.sel)) S.sel = pickDefault();
        renderAll();
    }
    async function loadLibrary() {
        try { S.library = (await api('/api/forseti/library')).items || []; } catch (e) { S.library = []; }
        renderLibrary(); renderList();
    }
    function pickDefault() {
        const rs = radios();
        const alert = rs.find((r) => { const l = levelOf(r.bssid); return l === 'likely' || l === 'confirmed'; });
        const mine = rs.find((r) => r.enrolled);
        const r = alert || mine || rs[0];
        return r ? keyOf(r) : null;
    }
    // A radio whose newest beacon is newer than last time just got measured: flash it.
    function noteArrivals() {
        const now = performance.now();
        radios().forEach((r) => {
            const k = keyOf(r), t = epoch(r.last_utc);
            if (S.lastSeen[k] && t > S.lastSeen[k]) S.flash[k] = now;
            S.lastSeen[k] = t;
        });
    }

    // ------------------------------------------------------------------------------------- render
    function renderAll() {
        renderRx(); renderBanner(); renderList(); renderDetail(); renderCompare(); renderLibrary(); renderTray();
        updateDomainTarget(true);
        redrawStatic();
    }

    function renderRx() {
        const el = $('#fz-rx'); if (!el) return;
        const st = S.status, rx = (S.snap && S.snap.receiver) || {};
        if (!st) { el.innerHTML = ''; return; }
        const live = rxLive();
        const mon = st.services['forseti-monitor'];
        const pills = [];
        pills.push(`<span class="fz-pill"><span class="fz-dot ${live ? 'on' : 'off'}"></span>${live
            ? `Receiver live · ch ${esc(rx.last_channel)} · ${esc(fmtDur(rx.stale_s))} ago`
            : 'Receiver not measuring'}</span>`);
        pills.push(`<span class="fz-pill"><span class="fz-dot ${st.hackrf_connected ? 'on' : 'off'}" style="animation:none"></span>HackRF ${st.hackrf_connected ? 'connected' : 'not connected'}${rx.serial ? ' · …' + esc(String(rx.serial).slice(-6)) : ''}</span>`);
        pills.push(`<span class="fz-pill"><span class="fz-dot ${mon === 'active' ? 'on' : 'warn'}" style="animation:none"></span>monitor ${esc(mon)}</span>`);
        if (st.version) pills.push(`<span class="fz-pill fz-dim">forseti-rf ${esc(st.version)}</span>`);
        el.innerHTML = dial(rx, S.snap && S.snap.focus) + pills.join('');
    }
    // The channel rotation as a ring; the channel captured last is lit, a focus channel ringed.
    function dial(rx, focus) {
        const rot = (rx && rx.rotation) || [];
        if (!rot.length) return '';
        const n = rot.length, R = 19, segs = [];
        rot.forEach((ch, i) => {
            const a0 = (i / n) * 2 * Math.PI - Math.PI / 2 + 0.06, a1 = ((i + 1) / n) * 2 * Math.PI - Math.PI / 2 - 0.06;
            const p = (a) => `${23 + R * Math.cos(a)},${23 + R * Math.sin(a)}`;
            const lit = ch === rx.last_channel, foc = focus && focus.channel === ch;
            segs.push(`<path d="M${p(a0)} A${R},${R} 0 0 1 ${p(a1)}" stroke="${foc ? C.mine : lit ? '#7dd3fc' : 'rgba(148,163,184,.35)'}" stroke-width="${lit || foc ? 5 : 3}" fill="none" stroke-linecap="round"><title>channel ${ch}</title></path>`);
        });
        return `<svg class="fz-dial" viewBox="0 0 46 46" aria-label="channel rotation">${segs.join('')}
            <text x="23" y="26.5" text-anchor="middle" font-size="9" fill="#e2e8f0" font-family="${MONO}">${esc(rx.last_channel || '')}</text></svg>`;
    }

    function renderBanner() {
        const el = $('#fz-banner'); if (!el) return;
        const st = S.status;
        if (st && !st.installed) {
            el.innerHTML = `<div class="fz-banner err"><div><b>Forseti isn't installed.</b> Ragnar installs the forseti-rf package on its next
                update (or run <code>sudo bash scripts/install_forseti.sh</code>). It needs a HackRF One; setup: docs/forseti.md.</div></div>`;
            return;
        }
        if (S.error && !S.snap) {
            el.innerHTML = `<div class="fz-banner err"><div><b>No measurements.</b> ${esc(S.error)}</div></div>`;
            return;
        }
        if (!S.snap) { el.innerHTML = ''; return; }
        const rx = S.snap.receiver || {}, why = [];
        if (st && !st.hackrf_connected) why.push('the HackRF is not connected');
        if (st && st.services['forseti-monitor'] !== 'active') why.push(`forseti-monitor is ${st.services['forseti-monitor']}`);
        if (!rxLive() && rx.stale_s != null) {
            el.innerHTML = `<div class="fz-banner"><div><b>No new measurements for ${esc(fmtDur(rx.stale_s))}</b>${why.length ? ': ' + esc(why.join(', ')) : ''}.
                Showing the last data, up to ${esc(dateStr(epoch(rx.last_capture_utc)))}. Forseti can't guard your networks until it records again.</div></div>`;
        } else if (!radios().length) {
            el.innerHTML = `<div class="fz-banner"><div><b>Listening, no beacons decoded yet.</b> The first ones appear within a few minutes.</div></div>`;
        } else el.innerHTML = '';
    }

    function filtered() {
        let rs = radios().slice();
        if (S.filter === 'mine') rs = rs.filter((r) => r.enrolled);
        if (S.filter === 'other') rs = rs.filter((r) => !r.enrolled);
        if (S.filter === 'alert') rs = rs.filter((r) => levelOf(r.bssid));
        const by = {
            ppm: (a, b) => a.ppm - b.ppm,
            snr: (a, b) => (b.snr_db || -99) - (a.snr_db || -99),
            name: (a, b) => nameOf(a).localeCompare(nameOf(b)),
            steady: (a, b) => (a.jitter_ppb == null ? 1e9 : a.jitter_ppb) - (b.jitter_ppb == null ? 1e9 : b.jitter_ppb),
        };
        return rs.sort(by[S.sort] || by.ppm);
    }

    function spark(hist, color, w, h) {
        if (!hist || hist.length < 2) return `<svg class="fz-spark" viewBox="0 0 ${w} ${h}"></svg>`;
        const step = Math.max(1, Math.floor(hist.length / 80)), pts = hist.filter((_, i) => i % step === 0);
        const v = pts.map((p) => p[1]), lo = pct(v, 2), hi = pct(v, 98), span = Math.max(hi - lo, 0.02);
        const mid = (lo + hi) / 2, t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1;
        const d = pts.map((p, i) => `${i ? 'L' : 'M'}${((p[0] - t0) / (t1 - t0 || 1) * w).toFixed(1)},${(h / 2 - clamp((p[1] - mid) / span, -0.5, 0.5) * (h - 4)).toFixed(1)}`).join('');
        return `<svg class="fz-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><path d="${d}" fill="none" stroke="${color}" stroke-width="1.4" vector-effect="non-scaling-stroke" opacity=".85"/></svg>`;
    }

    function badges(r) {
        const out = [];
        if (r.enrolled && roleOf(r) !== 'twin') out.push('<span class="fz-badge mine">yours</span>');
        const l = levelOf(r.bssid), ro = roleOf(r);
        if (ro === 'possible') out.push('<span class="fz-badge possible">possible</span>');
        if (ro === 'twin') out.push(`<span class="fz-badge alert">${l} twin</span>`);
        if (ro === 'victim') out.push('<span class="fz-badge alert">copied</span>');
        if (S.library.some((e) => e.bssid === r.bssid && e.channel === r.channel)) out.push('<span class="fz-badge saved">saved</span>');
        return out.length ? `<span class="fz-badges">${out.join('')}</span>` : '';
    }

    function renderList() {
        const el = $('#fz-radios'); if (!el) return;
        const rs = filtered();
        if (!rs.length) {
            el.innerHTML = `<div class="fz-empty">${radios().length ? 'No radios match this filter.' : 'No radios measured yet.'}</div>`;
            return;
        }
        el.innerHTML = rs.map((r) => {
            const col = colorOf(r);
            return `<button class="fz-card${keyOf(r) === S.sel ? ' sel' : ''}" style="--c:${col}" data-sel="${esc(keyOf(r))}">
                ${quartz(col)}
                <div style="min-width:0"><div class="fz-name"><span>${esc(nameOf(r))}</span>${badges(r)}</div>
                  <div class="fz-sub fz-mono"><span class="m">${esc(r.bssid)}</span><span class="c"><span class="sep"> · </span>ch ${esc(r.channel)} · ${esc(r.band)}</span></div></div>
                <div><div class="fz-ppm">${esc(fmtPpm(r.ppm, 3))}</div><div class="fz-hz">${r.jitter_ppb == null ? esc(plural(r.captures, 'capture')) : '±' + esc(r.jitter_ppb.toFixed(1)) + ' ppb'}</div></div>
                ${spark(r.history, col, 200, 22)}</button>`;
        }).join('');
    }

    function selected() { return radios().find((r) => keyOf(r) === S.sel) || null; }
    // A stat value, or a short "why not yet" in its place.
    function statV(x, nd, unit, why) {
        return x == null ? `<div class="v pending">${esc(why)}</div>` : `<div class="v">${esc(x.toFixed(nd))}<small>${esc(unit)}</small></div>`;
    }

    function renderDetail() {
        const el = $('#fz-detail'); if (!el) return;
        const r = selected();
        if (!r) { el.innerHTML = '<div class="fz-empty">Select a radio to see its crystal.</div>'; return; }
        const col = colorOf(r), th = thresholds(), live = rxLive(), focus = S.snap.focus;
        const inCmp = S.compare.includes(keyOf(r));
        const enr = r.enrolled, role = roleOf(r), off = mismatch(r);
        // Further from its registration than Forseti's 100 ppb tolerance: worth a note, and a way to update it.
        const drifted = !!(enr && enr.delta_ppb != null && role !== 'twin' && Math.abs(enr.delta_ppb) > th.history_tol_ppm * 1000);
        const dTxt = enr && enr.delta_ppb != null ? (enr.delta_ppb < 0 ? MINUS : '+') + (Math.abs(enr.delta_ppb) >= 1000
            ? (Math.abs(enr.delta_ppb) / 1000).toFixed(3) + ' ppm' : Math.abs(enr.delta_ppb).toFixed(1) + ' ppb') : '—';
        const enrAt = enr && enr.at ? 'on ' + dateStr(epoch(enr.at)) : '';
        const enrTxt = !enr ? 'Not registered'
            : role === 'twin' ? `<span style="color:#fecdd3">⚠ Sends the BSSID of your registered network <b>${esc(enr.name)}</b>, but its crystal is
                ${esc(dTxt)} from the registered one, and Forseti reports a ${esc(levelOf(r.bssid))} twin: not the radio you registered.</span>`
            : `Registered as <b>${esc(enr.name)}</b> ${esc(enrAt)} · now ${esc(dTxt)} from that value`;
        const ownActions = role === 'twin' ? ''
            : enr ? `${drifted ? '<button class="fz-btn" data-act="enroll">✓ Register again</button>' : ''}<button class="fz-btn ghost" data-act="forget">Unregister</button>`
            : '<button class="fz-btn" data-act="enroll">✓ Register as mine</button>';
        // Forseti's latest analysis plus Watchtower's history, most severe and newest first, without the
        // Watchtower copies of the same verdicts; a few shown, the rest behind a button.
        const vs = ((S.snap.verdicts) || []).filter((v) => v.bssid === r.bssid).map((v) => ({
            level: v.level, t: epoch(v.ts_utc), head: `Forseti · ${v.detector}`, text: v.summary || '', cur: currentVerdict(v) }));
        const seen = new Set(vs.map((v) => v.text));
        const ws = S.alerts.filter((a) => a.target === r.bssid && !seen.has(a.title || a.summary || '')).map((a) => ({
            level: SEV_LEVEL[a.severity] || '', t: epoch(a.ts), head: 'Watchtower', text: a.title || a.summary || '', cur: currentAlert(a) }));
        const byRank = (p, q) => (LEVEL_RANK[q.level] || 0) - (LEVEL_RANK[p.level] || 0) || (q.t || 0) - (p.t || 0);
        const all = vs.concat(ws), now = all.filter((e) => e.cur).sort(byRank), old = all.filter((e) => !e.cur).sort((p, q) => (q.t || 0) - (p.t || 0));
        const counts = {};
        now.forEach((e) => { counts[e.level] = (counts[e.level] || 0) + 1; });
        const SHOWN = 3, showAll = S.vOpen === keyOf(r);
        const shown = showAll ? now.concat(old) : now.slice(0, SHOWN), hidden = now.length + old.length - shown.length;
        const countTxt = ['confirmed', 'likely', 'possible'].filter((l) => counts[l]).map((l) => `${counts[l]} ${l}`).join(' · ');
        const oldTxt = old.length ? `${plural(old.length, 'earlier alert')}, newest ${dateStr(old[0].t)}` : '';
        const verdictHtml = (e) => `<div class="fz-verdict ${esc(e.level)}${e.cur ? '' : ' old'}"><div class="t">${esc(e.head)}${e.t ? ' · ' + esc(dateStr(e.t)) : ''}${e.cur ? '' : ' · earlier'}</div>${esc(e.text)}</div>`;
        const twins = radios().filter((o) => o.bssid === r.bssid && keyOf(o) !== keyOf(r));
        const measuringHere = focus && focus.channel === r.channel;
        const sibs = siblingsOf(r);
        el.innerHTML = `
          <div class="fz-dhead">
            <div class="fz-dtitle">${quartz(col)}<div style="min-width:0"><h3>${esc(nameOf(r))}${badges(r)}</h3>
              <div class="fz-tags"><span class="fz-tag2 fz-mono">${esc(r.bssid)}</span><span class="fz-tag2">ch ${esc(r.channel)} · ${esc(r.band)}</span>
                <span class="fz-tag2">${r.protected ? 'protected (WPA2/3)' : 'open'}</span><span class="fz-tag2">${esc((r.phy || []).join(' + ').toUpperCase())}</span>
                ${r.ssid && enr && enr.name !== r.ssid ? `<span class="fz-tag2">“${esc(r.ssid)}”</span>` : ''}</div>
              <div class="fz-dim" style="font-size:.78rem;margin-top:.3rem">${enrTxt}</div></div></div>
            <div class="fz-actions">
              <button class="fz-btn primary" data-act="measure" ${live ? '' : 'disabled title="The receiver is not measuring"'}>◎ ${measuringHere ? 'Measuring…' : 'Measure now'}</button>
              ${ownActions}
              <button class="fz-btn" data-act="save">⬇ Save fingerprint</button>
              <button class="fz-btn${inCmp ? ' on' : ''}" data-act="compare">⇆ ${inCmp ? 'In compare' : 'Compare'}</button></div>
          </div>
          ${measuringHere ? `<div class="fz-measuring"><span class="fz-radar"></span><div>Measuring channel ${esc(focus.channel)} · <b id="fz-focus-left">${esc(fmtDur(focus.remaining_s))}</b> left.
             Two of every three captures go here; new beacons appear as they are decoded (about every 40 s).</div>
             <button class="fz-btn ghost" data-act="unfocus" style="margin-left:auto">Stop</button></div>` : ''}
          ${drifted ? `<div class="fz-measuring fz-drift">◷ <div>Its crystal has moved <b>${esc(dTxt)}</b> since it was registered ${esc(enrAt)}${off
             ? `: more than the ${esc((th.enrolled_tol_ppm * 1000).toFixed(0))} ppb Forseti allows against a registration before it has the radio's own history` : ''}.
             Crystals drift slowly with age and temperature. A copy shows up differently: as a second crystal at the same time, or a sudden jump.
             If this is your own router and nothing else changed, register it again to update the value.</div></div>` : ''}
          ${sibs.length ? `<div class="fz-measuring" style="border-color:rgba(167,139,250,.45);background:rgba(76,29,149,.16)">◈ Shares its crystal with
             ${sibs.map((o) => `<b>${esc(nameOf(o))}</b> (${esc(o.bssid)}, ${esc((Math.abs(o.ppm - r.ppm) * 1000).toFixed(1))} ppb apart)`).join(', ')}:
             one device sending ${sibs.length + 1} networks.</div>` : ''}
          ${twins.length ? `<div class="fz-measuring" style="border-color:rgba(251,113,133,.45);background:rgba(127,29,29,.18)">⚠ The same BSSID is also heard on
             ${twins.map((o) => `ch ${esc(o.channel)} at ${esc(fmtPpm(o.ppm, 3))}`).join(', ')}.
             ${twins.some((o) => Math.abs(o.ppm - r.ppm) > th.split_ppm) ? 'That is a different crystal: one BSSID, two radios.' : 'Same crystal.'}</div>` : ''}
          <div class="fz-stats">
            <div class="fz-stat big"><div class="k">Crystal offset</div><div class="v">${esc(fmtPpm(r.ppm))}</div>
              <div class="h">${esc(fmtHz(r.offset_hz))} on ${(r.carrier_hz / 1e6).toFixed(0)} MHz, against this receiver${r.recent_raw
                ? `<br><span class="fz-warn-t">${esc(plural(r.recent_raw, 'beacon'))} not yet corrected for the receiver's own drift: Forseti's next analysis does that</span>` : ''}</div></div>
            <div class="fz-stat"><div class="k">Beacon noise</div>${statV(r.noise_ppb, 2, 'ppb', 'needs 5 beacons in one capture')}
              <div class="h">precision of one beacon</div></div>
            <div class="fz-stat"><div class="k">Jitter</div>${statV(r.jitter_ppb, 1, 'ppb', `needs 3 captures, has ${r.captures}`)}
              <div class="h">capture to capture</div></div>
            <div class="fz-stat"><div class="k">Spread, ${esc(hoursLabel(S.snap.window.hours))}</div>${statV(r.spread_ppb, 0, 'ppb', `needs 3 captures, has ${r.captures}`)}
              <div class="h">middle 90% · tolerance ${(th.history_tol_ppm * 1000).toFixed(0)} ppb</div></div>
            <div class="fz-stat"><div class="k">Up for</div><div class="v">${esc(fmtDur(r.uptime_s))}</div>
              <div class="h">from its TSF clock</div></div>
            <div class="fz-stat"><div class="k">Signal</div><div class="v">${esc(r.snr_db == null ? '—' : r.snr_db.toFixed(1))}<small>dB SNR</small></div>
              <div class="h">${esc(plural(r.frames, 'beacon'))} in ${esc(plural(r.captures, 'capture'))}</div></div>
          </div>
          <div class="fz-drow">
            <div class="fz-phasor-box"><canvas id="fz-phasor"></canvas>
              <p>Its carrier turns <b class="fz-mono">${esc(Math.abs(r.offset_hz).toLocaleString(undefined, { maximumFractionDigits: 0 }))}</b> times a second
                 ${r.offset_hz < 0 ? 'backwards' : 'forwards'} against our receiver. Shown ${SLOW.toLocaleString()}× slower.</p></div>
            <div class="fz-chart"><h4>Every beacon, last ${esc(S.snap.window.beacon_minutes)} min<span>one dot each, against its current offset</span></h4>
              <canvas id="fz-scatter"></canvas></div>
          </div>
          <div class="fz-drow2">
            <div class="fz-chart"><h4>${esc(hoursLabel(S.snap.window.hours))}<span>median of each capture${enr ? ', with the registered value' : ''}</span></h4>
              <canvas id="fz-trace"></canvas></div>
            <div class="fz-chart"><h4>Inside one capture<span id="fz-one-h"></span></h4><canvas id="fz-one"></canvas></div>
          </div>
          ${all.length ? `<div class="fz-verdicts"><div class="fz-vhead">Alerts for this BSSID<span>${esc(countTxt || 'none now')}</span></div>
            ${now.length ? '' : `<div class="fz-dim fz-vnone">No alerts on the data shown here${old.length ? ` · ${esc(oldTxt)}` : ''}.</div>`}
            ${shown.map(verdictHtml).join('')}
            ${hidden > 0 || showAll ? `<button class="fz-btn ghost fz-vmore" data-act="v-more">${showAll ? 'Show fewer'
              : now.length > SHOWN ? `Show all ${now.length + old.length}` : `Show ${plural(old.length, 'earlier alert')}`}</button>` : ''}</div>` : ''}`;
        drawScatter(); drawTrace(); drawOne(); drawPhasor(performance.now());
    }

    // ------------------------------------------------------------------------------- crystal field
    function updateDomainTarget(snap) {
        const rs = radios();
        if (!rs.length) { S.dom.target = [-10, 10]; if (!S.dom.cur) S.dom.cur = S.dom.target.slice(); return; }
        const r = selected();
        let a, b;
        if (S.zoom && r) {
            const near = rs.filter((o) => Math.abs(o.ppm - r.ppm) < 1.5).map((o) => o.ppm);
            const half = Math.max(0.3, 3 * ((r.spread_ppb || 50) / 1000), (Math.max(...near) - Math.min(...near)) / 2 + 0.15);
            a = r.ppm - half; b = r.ppm + half;
        } else {
            const v = rs.map((o) => o.ppm), lo = Math.min(...v), hi = Math.max(...v);
            const pad = Math.max(1.5, (hi - lo) * 0.08);
            a = lo - pad; b = hi + pad;
        }
        S.dom.target = [a, b];
        if (!S.dom.cur || snap && !S.dom.cur) S.dom.cur = [a, b];
    }
    const fieldPad = { l: 18, r: 18, t: 34, b: 30 };
    function fx(c, ppm) { const [a, b] = S.dom.cur; return fieldPad.l + (ppm - a) / (b - a) * (c.w - fieldPad.l - fieldPad.r); }

    function drawField(now) {
        const c = canvas('fz-field'); if (!c) return;
        now = now || performance.now();
        const ctx = c.ctx, { w, h } = c, y0 = h - fieldPad.b, top = fieldPad.t;
        if (S.dom.target) {   // ease the axis toward its target
            if (!S.dom.cur || S.still) S.dom.cur = S.dom.target.slice();
            else { S.dom.cur[0] += (S.dom.target[0] - S.dom.cur[0]) * 0.16; S.dom.cur[1] += (S.dom.target[1] - S.dom.cur[1]) * 0.16; }
        }
        const [a, b] = S.dom.cur || [-10, 10];
        ctx.clearRect(0, 0, w, h);
        const bg = ctx.createLinearGradient(0, 0, 0, h);
        bg.addColorStop(0, '#081022'); bg.addColorStop(1, '#04070f');
        ctx.fillStyle = bg; ctx.fillRect(0, 0, w, h);

        // axis, grid and the nominal (0 ppm)
        const tk = ticks(a, b, Math.max(4, Math.floor(w / 110)));
        ctx.lineWidth = 1;
        tk.vals.forEach((v) => {
            const x = fx(c, v);
            ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(x, top - 14); ctx.lineTo(x, y0); ctx.stroke();
            text(ctx, tickLabel(v, tk.st), x, y0 + 16, C.dim, 11, 'center', 'alphabetic', MONO);
        });
        ctx.strokeStyle = C.axis; ctx.beginPath(); ctx.moveTo(fieldPad.l, y0 + .5); ctx.lineTo(w - fieldPad.r, y0 + .5); ctx.stroke();
        text(ctx, 'ppm', w - fieldPad.r, y0 + 28, C.dim, 10, 'right', 'alphabetic');
        if (a < 0 && b > 0) {
            const x0 = fx(c, 0);
            ctx.setLineDash([3, 4]); ctx.strokeStyle = 'rgba(226,232,240,.28)'; ctx.beginPath(); ctx.moveTo(x0, top - 18); ctx.lineTo(x0, y0); ctx.stroke(); ctx.setLineDash([]);
            text(ctx, 'nominal', x0, top - 22, C.dim, 10, 'center');
        }
        const scaleEl = $('#fz-scale');
        if (scaleEl) scaleEl.textContent = `axis: ${tickLabel(b - a, niceStep(b - a, 4))} ppm wide · 1 ppm = 2.44 kHz at 2.4 GHz`;

        const rs = radios(), th = thresholds(), sel = selected(), span = b - a;
        if (S.zoom && sel) {   // Forseti's split threshold around the selected crystal
            const xl = fx(c, sel.ppm - th.split_ppm), xr = fx(c, sel.ppm + th.split_ppm);
            ctx.fillStyle = 'rgba(34,211,238,.06)'; ctx.fillRect(xl, top - 10, xr - xl, y0 - top + 10);
            ctx.strokeStyle = 'rgba(34,211,238,.35)'; ctx.setLineDash([2, 3]);
            [xl, xr].forEach((x) => { ctx.beginPath(); ctx.moveTo(x, top - 10); ctx.lineTo(x, y0); ctx.stroke(); }); ctx.setLineDash([]);
            text(ctx, `±${th.split_ppm} ppm: closer than this, Forseti can't split two crystals`, (xl + xr) / 2, top - 14, 'rgba(165,243,252,.75)', 10, 'center');
        }
        // label layout first: fixed rows at the top, so nothing overlaps; radios sharing a crystal share a label
        const vis = rs.map((r) => ({ r, x: fx(c, r.ppm) })).filter((t) => t.x > -40 && t.x < w + 40).sort((p, q) => p.x - q.x);
        const groups = [];
        vis.forEach((t) => {
            const g = groups[groups.length - 1];
            if (g && Math.abs(g.x - t.x) < 3 && g.items.some((o) => o.r.channel === t.r.channel && Math.abs(o.r.ppm - t.r.ppm) <= SIBLING_PPM)) g.items.push(t);
            else groups.push({ x: t.x, items: [t] });
        });
        const rowEnd = [];
        ctx.font = '600 11px ui-sans-serif, system-ui, sans-serif';
        groups.forEach((g) => {
            const names = [...new Set(g.items.map((t) => nameOf(t.r)))];
            g.label = names.slice(0, 3).join(' + ') + (names.length > 3 ? ' …' : '');
            const wl = Math.max(ctx.measureText(g.label).width, 56) + 12;
            g.lx = clamp(g.x, wl / 2 + 2, w - wl / 2 - 2);
            let row = 0;
            while (rowEnd[row] != null && rowEnd[row] > g.lx - wl / 2 && row < 4) row++;
            rowEnd[row] = g.lx + wl / 2; g.row = row;
        });
        const nRows = Math.max(1, rowEnd.length), lineTop = top + nRows * 24 + 10, avail = y0 - lineTop;
        const tops = [];
        groups.forEach((g) => g.items.forEach((t) => {
            const r = t.r, x = t.x, col = colorOf(r), k = keyOf(r), isSel = k === S.sel, isHover = S.hover === k, ro = roleOf(r);
            const H = avail * (0.45 + 0.55 * clamp((r.snr_db || 0) / 22, 0, 1)), yt = y0 - H;
            const kd = kdeOf(r), widthPx = (kd.hi - kd.lo) / span * (c.w - fieldPad.l - fieldPad.r);
            ctx.save();
            if (widthPx > 6) {   // zoomed in far enough (or a drifting crystal): its real distribution
                ctx.beginPath(); ctx.moveTo(fx(c, kd.lo), y0);
                for (let i = 0; i < kd.ys.length; i++) ctx.lineTo(fx(c, kd.lo + (kd.hi - kd.lo) * i / (kd.ys.length - 1)), y0 - kd.ys[i] * H);
                ctx.lineTo(fx(c, kd.hi), y0); ctx.closePath();
                const g = ctx.createLinearGradient(0, yt, 0, y0); g.addColorStop(0, col + 'aa'); g.addColorStop(1, col + '0c');
                ctx.fillStyle = g; ctx.shadowColor = col; ctx.shadowBlur = S.still ? 0 : 16; ctx.fill();
            }
            const g2 = ctx.createLinearGradient(0, yt, 0, y0); g2.addColorStop(0, col); g2.addColorStop(1, col + '22');
            ctx.strokeStyle = g2; ctx.lineWidth = isSel ? 3 : isHover ? 2.4 : 1.8;
            ctx.shadowColor = col; ctx.shadowBlur = S.still ? 0 : (isSel ? 22 : 12);
            ctx.beginPath(); ctx.moveTo(x, y0); ctx.lineTo(x, yt); ctx.stroke();
            ctx.fillStyle = ro === 'possible' ? C.poss : '#fff';
            ctx.beginPath(); ctx.arc(x, yt, isSel ? 4.5 : 3.4, 0, 2 * Math.PI); ctx.fill();
            ctx.restore();
            if (ro === 'twin' || ro === 'victim') {   // an alert ring, pulsing on the copy
                ctx.strokeStyle = C.alert; ctx.lineWidth = 1.5;
                ctx.globalAlpha = ro === 'twin' && !S.still ? 0.5 + 0.4 * Math.sin(now / 260) : 0.7;
                ctx.beginPath(); ctx.arc(x, yt, ro === 'twin' ? 9 : 7, 0, 2 * Math.PI); ctx.stroke(); ctx.globalAlpha = 1;
            }
            const f = S.flash[k];   // a fresh measurement pulses outwards
            if (f && now - f < 2600) {
                const p = (now - f) / 2600;
                ctx.strokeStyle = col; ctx.globalAlpha = 1 - p; ctx.lineWidth = 2;
                ctx.beginPath(); ctx.arc(x, yt, 4 + p * 26, 0, 2 * Math.PI); ctx.stroke(); ctx.globalAlpha = 1;
            }
            if (isSel) {
                ctx.strokeStyle = '#fff'; ctx.globalAlpha = S.still ? 0.6 : 0.45 + 0.25 * Math.sin(now / 420); ctx.lineWidth = 1.2;
                ctx.beginPath(); ctx.arc(x, yt, 13, 0, 2 * Math.PI); ctx.stroke(); ctx.globalAlpha = 1;
            }
            tops.push({ r, x, yt, col, isSel });
        }));
        // labels with leader lines down to the line tops
        groups.forEach((g) => {
            const t = g.items[0], ly = top + g.row * 24 + 9, sel = g.items.some((o) => keyOf(o.r) === S.sel);
            const ty = Math.min(...g.items.map((o) => tops.find((q) => q.r === o.r).yt));
            ctx.strokeStyle = t.r && colorOf(t.r) + '55'; ctx.lineWidth = 1; ctx.setLineDash([2, 3]);
            ctx.beginPath(); ctx.moveTo(g.lx, ly + 16); ctx.lineTo(g.x, ty - 7); ctx.stroke(); ctx.setLineDash([]);
            text(ctx, g.label, g.lx, ly, sel ? '#fff' : '#cbd5e1', 11, 'center', 'alphabetic', 'ui-sans-serif, system-ui, sans-serif');
            const tw = g.items.find((o) => roleOf(o.r) === 'twin');
            text(ctx, sgn(t.r.ppm, span < 3 ? 4 : 2), g.lx, ly + 12, colorOf((tw || t).r), 10, 'center', 'alphabetic', MONO);
        });
        // one BSSID at two offsets: the bridge between them
        const byB = {};
        tops.forEach((t) => { (byB[t.r.bssid] = byB[t.r.bssid] || []).push(t); });
        Object.values(byB).forEach((g) => {
            if (g.length < 2) return;
            g.sort((p, q) => p.x - q.x);
            for (let i = 1; i < g.length; i++) {
                const p = g[i - 1], q = g[i];
                if (Math.abs(p.r.ppm - q.r.ppm) <= th.split_ppm) continue;
                const apex = Math.max(lineTop - 4, Math.min(p.yt, q.yt) - 34);
                ctx.strokeStyle = C.alert; ctx.lineWidth = 1.6; ctx.setLineDash([5, 4]);
                ctx.shadowColor = C.alert; ctx.shadowBlur = S.still ? 0 : 10;
                ctx.beginPath(); ctx.moveTo(p.x, p.yt); ctx.quadraticCurveTo((p.x + q.x) / 2, 2 * apex - (p.yt + q.yt) / 2, q.x, q.yt); ctx.stroke();
                ctx.setLineDash([]); ctx.shadowBlur = 0;
                ctx.fillStyle = 'rgba(4,7,15,.85)'; ctx.fillRect((p.x + q.x) / 2 - 82, apex - 10, 164, 16);
                text(ctx, `one BSSID · two crystals · ${Math.abs(q.r.ppm - p.r.ppm).toFixed(2)} ppm`, (p.x + q.x) / 2, apex + 2, '#fecdd3', 11, 'center');
            }
        });
        if (!rs.length) text(ctx, S.snap ? 'no radios measured yet' : S.error ? 'no measurements' : 'loading…', w / 2, h / 2, C.dim, 13, 'center');
        S._tops = tops;
    }

    function onFieldHover(e) {
        const rect = e.currentTarget.getBoundingClientRect(), mx = e.clientX - rect.left;
        let best = null, bd = 14;
        (S._tops || []).forEach((t) => { const d = Math.abs(t.x - mx); if (d < bd) { bd = d; best = t; } });
        const tip = $('#fz-tip');
        S.hover = best ? keyOf(best.r) : null;
        if (!best) { tip.hidden = true; if (S.still) drawField(); return; }
        const r = best.r;
        tip.innerHTML = `<b>${esc(nameOf(r))}</b><br><span class="fz-mono">${esc(r.bssid)}</span> · ch ${esc(r.channel)}<br>
            <span class="fz-mono" style="color:${best.col}">${esc(fmtPpm(r.ppm))}</span> · ${esc(fmtHz(r.offset_hz))}<br>
            <span class="fz-dim">jitter ${esc(fmtPpb(r.jitter_ppb))} · SNR ${esc(r.snr_db == null ? '—' : r.snr_db.toFixed(0))} dB</span>`;
        tip.style.left = clamp(best.x, 90, rect.width - 90) + 'px'; tip.style.top = Math.max(60, best.yt) + 'px'; tip.hidden = false;
        if (S.still) drawField();
    }
    function onFieldClick(e) { onFieldHover(e); if (S.hover) select(S.hover); }

    // ------------------------------------------------------------------------------- detail charts
    function drawPhasor(now) {
        const c = canvas('fz-phasor'), r = selected(); if (!c || !r) return;
        const ctx = c.ctx, { w, h } = c, cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 14, col = colorOf(r);
        ctx.clearRect(0, 0, w, h);
        ctx.strokeStyle = 'rgba(148,163,184,.18)'; ctx.lineWidth = 1;
        [1, 0.66, 0.33].forEach((f) => { ctx.beginPath(); ctx.arc(cx, cy, R * f, 0, 2 * Math.PI); ctx.stroke(); });
        // the receiver's own clock: a fixed reference at 12 o'clock
        ctx.strokeStyle = 'rgba(226,232,240,.35)'; ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx, cy - R); ctx.stroke(); ctx.setLineDash([]);
        text(ctx, 'receiver', cx, cy - R - 4, C.dim, 9, 'center');
        const rate = (r.offset_hz / SLOW) * 2 * Math.PI;            // rad/s on screen
        const ang = S.still ? -Math.PI / 4 : (now / 1000) * rate;  // counter-clockwise for positive offsets
        const toXY = (aa, rr) => [cx + rr * Math.sin(aa) * -1, cy - rr * Math.cos(aa)];
        if (!S.still) {
            for (let i = 14; i >= 1; i--) {   // trail
                const [tx, ty] = toXY(ang - rate * i * 0.03, R);
                ctx.fillStyle = col; ctx.globalAlpha = (15 - i) / 30;
                ctx.beginPath(); ctx.arc(tx, ty, 3, 0, 2 * Math.PI); ctx.fill();
            }
            ctx.globalAlpha = 1;
        }
        const [px, py] = toXY(ang, R);
        ctx.strokeStyle = col; ctx.lineWidth = 3; ctx.shadowColor = col; ctx.shadowBlur = S.still ? 0 : 14;
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(px, py); ctx.stroke();
        ctx.fillStyle = '#fff'; ctx.beginPath(); ctx.arc(px, py, 4, 0, 2 * Math.PI); ctx.fill(); ctx.shadowBlur = 0;
        ctx.font = `12px ${MONO}`;
        const lw = ctx.measureText(fmtHz(r.offset_hz)).width + 12;
        ctx.fillStyle = 'rgba(2,6,23,.85)'; ctx.fillRect(cx - lw / 2, cy + R * 0.42 - 9, lw, 18);
        text(ctx, fmtHz(r.offset_hz), cx, cy + R * 0.42, '#fff', 12, 'center', 'middle', MONO);
    }

    function drawScatter() {
        const c = canvas('fz-scatter'), r = selected(); if (!c || !r) return;
        const ctx = c.ctx, { w, h } = c, th = thresholds();
        const pad = { l: 46, r: 54, t: 10, b: 20 };
        ctx.clearRect(0, 0, w, h);
        const t1 = windowEnd(), t0 = t1 - 60 * S.snap.window.beacon_minutes;
        const bs = r.beacons || [];
        const dev = bs.map((p) => (p[1] - r.ppm) * 1000);
        const tol = th.history_tol_ppm * 1000;
        let ymax = Math.max(tol * 1.6, 1.15 * (dev.length ? pct(dev.map(Math.abs), 99) : 0));
        if (r.enrolled && r.enrolled.delta_ppb != null) ymax = Math.max(ymax, Math.abs(r.enrolled.delta_ppb) * 1.25);
        ymax = Math.min(ymax, 3000);
        const X = (t) => pad.l + (t - t0) / (t1 - t0) * (w - pad.l - pad.r);
        const Y = (d) => pad.t + (1 - (d + ymax) / (2 * ymax)) * (h - pad.t - pad.b);
        // tolerance band
        ctx.fillStyle = 'rgba(34,211,238,.07)'; ctx.fillRect(pad.l, Y(tol), w - pad.l - pad.r, Y(-tol) - Y(tol));
        ctx.strokeStyle = 'rgba(34,211,238,.25)'; ctx.setLineDash([3, 3]);
        [tol, -tol].forEach((d) => { ctx.beginPath(); ctx.moveTo(pad.l, Y(d)); ctx.lineTo(w - pad.r, Y(d)); ctx.stroke(); }); ctx.setLineDash([]);
        text(ctx, `±${tol.toFixed(0)} ppb`, w - pad.r + 4, Y(tol) + 4, 'rgba(165,243,252,.7)', 9);
        const yt = ticks(-ymax, ymax, 4);
        yt.vals.forEach((v) => {
            ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(pad.l, Y(v)); ctx.lineTo(w - pad.r, Y(v)); ctx.stroke();
            text(ctx, (v > 0 ? '+' : v < 0 ? MINUS : '') + Math.abs(v).toFixed(0), pad.l - 6, Y(v) + 3, C.dim, 9, 'right', 'alphabetic', MONO);
        });
        text(ctx, 'ppb', 4, pad.t + 8, C.dim, 9);
        timeTicks(t0, t1, 4).forEach((t) => text(ctx, clock(t), X(t), h - 5, C.dim, 9, 'center'));
        if (r.enrolled && r.enrolled.delta_ppb != null) {
            const y = Y(-r.enrolled.delta_ppb);
            ctx.strokeStyle = C.mine; ctx.setLineDash([6, 3]); ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke(); ctx.setLineDash([]);
            text(ctx, 'registered', w - pad.r + 4, y + 3, C.mine, 9);
        }
        const col = colorOf(r);
        const newest = bs.length ? bs[bs.length - 1][0] : 0;
        bs.forEach((p, i) => {
            const d = dev[i], x = X(p[0]), y = Y(clamp(d, -ymax, ymax));
            const fresh = newest - p[0] < 3;
            ctx.globalAlpha = clamp(0.3 + (p[2] || 0) / 30, 0.3, 0.95);
            ctx.fillStyle = Math.abs(d) > ymax ? C.alert : col;
            ctx.beginPath(); ctx.arc(x, y, fresh ? 2.8 : 2, 0, 2 * Math.PI); ctx.fill();
        });
        ctx.globalAlpha = 1;
        // marginal histogram on the right
        const bins = 40, hist = new Array(bins).fill(0);
        dev.forEach((d) => { const i = Math.floor((clamp(d, -ymax, ymax * 0.9999) + ymax) / (2 * ymax) * bins); hist[i]++; });
        const mx = Math.max(1, ...hist), bw = (h - pad.t - pad.b) / bins;
        ctx.fillStyle = col + '88';
        hist.forEach((n, i) => { const L = n / mx * (pad.r - 14); ctx.fillRect(w - pad.r + 10, h - pad.b - (i + 1) * bw + 0.5, L, Math.max(1, bw - 1)); });
        if (!bs.length) text(ctx, 'no beacons in this window', w / 2, h / 2, C.dim, 12, 'center');
    }

    // The newest capture's beacons on a ppb scale: how precisely one beacon pins the crystal.
    function drawOne() {
        const c = canvas('fz-one'), r = selected(); if (!c || !r) return;
        const ctx = c.ctx, { w, h } = c, pad = { l: 40, r: 10, t: 12, b: 20 }, th = thresholds();
        ctx.clearRect(0, 0, w, h);
        const bs = r.beacons || [], hd = $('#fz-one-h');
        if (!bs.length) { text(ctx, 'no beacons in this window', w / 2, h / 2, C.dim, 12, 'center'); if (hd) hd.textContent = ''; return; }
        const tl = bs[bs.length - 1][0], cap = bs.filter((p) => tl - p[0] <= 2.5);
        const m = median(cap.map((p) => p[1])), dev = cap.map((p) => (p[1] - m) * 1000);
        const sd = 1.4826 * median(dev.map(Math.abs));
        const ym = Math.max(2, 1.25 * Math.max(...dev.map(Math.abs)), 3 * sd);
        const t0 = cap[0][0], t1 = Math.max(tl, t0 + 0.5);
        const X = (t) => pad.l + (t - t0) / (t1 - t0) * (w - pad.l - pad.r), Y = (d) => pad.t + (1 - (d + ym) / (2 * ym)) * (h - pad.t - pad.b);
        ticks(-ym, ym, 4).vals.forEach((d) => {
            ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(pad.l, Y(d)); ctx.lineTo(w - pad.r, Y(d)); ctx.stroke();
            text(ctx, (d > 0 ? '+' : d < 0 ? MINUS : '') + Math.abs(d).toFixed(ym < 5 ? 1 : 0), pad.l - 5, Y(d) + 3, C.dim, 9, 'right', 'alphabetic', MONO);
        });
        text(ctx, 'ppb', 4, pad.t + 6, C.dim, 9);
        text(ctx, '0 s', X(t0), h - 5, C.dim, 9, 'center'); text(ctx, (t1 - t0).toFixed(1) + ' s', X(t1), h - 5, C.dim, 9, 'right');
        const col = colorOf(r);
        ctx.strokeStyle = col + '55'; ctx.beginPath(); ctx.moveTo(pad.l, Y(0)); ctx.lineTo(w - pad.r, Y(0)); ctx.stroke();
        cap.forEach((p, i) => {
            ctx.fillStyle = col; ctx.shadowColor = col; ctx.shadowBlur = S.still ? 0 : 8;
            ctx.beginPath(); ctx.arc(X(p[0]), Y(dev[i]), 3.2, 0, 2 * Math.PI); ctx.fill();
        });
        ctx.shadowBlur = 0;
        if (hd) hd.textContent = `${cap.length} beacons at ${clock(tl)} · σ ${sd.toFixed(sd < 10 ? 1 : 0)} ppb` +
            (sd > 0 ? ` · Forseti's ${(th.history_tol_ppm * 1000).toFixed(0)} ppb tolerance is ${Math.round(th.history_tol_ppm * 1000 / sd)}× wider` : '');
    }

    function drawTrace() {
        const c = canvas('fz-trace'), r = selected(); if (!c || !r) return;
        const ctx = c.ctx, { w, h } = c, th = thresholds();
        const pad = { l: 64, r: 14, t: 10, b: 20 };
        ctx.clearRect(0, 0, w, h);
        const hs = r.history || [];
        if (hs.length < 2) { text(ctx, 'not enough captures yet', w / 2, h / 2, C.dim, 12, 'center'); return; }
        const t1 = windowEnd(), t0 = t1 - 3600 * S.snap.window.hours;
        const v = hs.map((p) => p[1]);
        let lo = pct(v, 1), hi = pct(v, 99);
        if (r.enrolled && r.enrolled.ppm != null) { lo = Math.min(lo, r.enrolled.ppm - r.enrolled.tol_ppm); hi = Math.max(hi, r.enrolled.ppm + r.enrolled.tol_ppm); }
        const mid = (lo + hi) / 2, half = Math.max((hi - lo) / 2 * 1.15, 0.08);
        lo = mid - half; hi = mid + half;
        const X = (t) => pad.l + (t - t0) / (t1 - t0) * (w - pad.l - pad.r);
        const Y = (p) => pad.t + (hi - p) / (hi - lo) * (h - pad.t - pad.b);
        const yt = ticks(lo, hi, 4);
        yt.vals.forEach((p) => {
            ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(pad.l, Y(p)); ctx.lineTo(w - pad.r, Y(p)); ctx.stroke();
            text(ctx, sgn(p, Math.max(2, -Math.floor(Math.log10(yt.st)))), pad.l - 6, Y(p) + 3, C.dim, 9, 'right', 'alphabetic', MONO);
        });
        text(ctx, 'ppm', 4, pad.t + 8, C.dim, 9);
        timeTicks(t0, t1, 6).forEach((t) => text(ctx, clock(t), X(t), h - 5, C.dim, 9, 'center'));
        if (r.enrolled && r.enrolled.ppm != null) {
            const e = r.enrolled;
            ctx.fillStyle = 'rgba(34,211,238,.07)'; ctx.fillRect(pad.l, Y(e.ppm + e.tol_ppm), w - pad.l - pad.r, Y(e.ppm - e.tol_ppm) - Y(e.ppm + e.tol_ppm));
            ctx.strokeStyle = C.mine; ctx.setLineDash([6, 3]); ctx.beginPath(); ctx.moveTo(pad.l, Y(e.ppm)); ctx.lineTo(w - pad.r, Y(e.ppm)); ctx.stroke(); ctx.setLineDash([]);
            text(ctx, `registered ±${(e.tol_ppm * 1000).toFixed(0)} ppb`, pad.l + 6, Y(e.ppm - e.tol_ppm) - 4, C.mine, 9, 'left');
        }
        const col = colorOf(r);
        ctx.strokeStyle = col; ctx.lineWidth = 1.6; ctx.shadowColor = col; ctx.shadowBlur = S.still ? 0 : 8;
        ctx.beginPath();
        let prev = null;
        hs.forEach((p) => {
            const x = X(p[0]), y = Y(clamp(p[1], lo, hi));
            if (prev == null || p[0] - prev > 900) ctx.moveTo(x, y); else ctx.lineTo(x, y);   // gaps stay gaps
            prev = p[0];
        });
        ctx.stroke(); ctx.shadowBlur = 0;
    }

    // ------------------------------------------------------------------------------- compare
    function compareItems() {
        return S.compare.map((k, i) => {
            const col = CMP_COLORS[i % CMP_COLORS.length];
            if (k.startsWith('lib:')) {
                const e = S.library.find((x) => 'lib:' + x.id === k);
                return e && { key: k, col, label: (e.ssid || 'hidden') + ' (saved ' + dateStr(e.saved_at) + ')', ppm: e.ppm, history: e.history || [],
                    jitter_ppb: e.jitter_ppb, spread_ppb: e.spread_ppb, noise_ppb: e.noise_ppb, bssid: e.bssid, id: e.id, receiver: e.receiver, saved: true };
            }
            const r = radios().find((x) => keyOf(x) === k);
            return r && { key: k, col, label: nameOf(r) + ' · ch ' + r.channel, ppm: r.ppm, history: r.history || [], jitter_ppb: r.jitter_ppb,
                spread_ppb: r.spread_ppb, noise_ppb: r.noise_ppb, bssid: r.bssid, channel: r.channel, receiver: (S.snap.receiver || {}).serial };
        }).filter(Boolean);
    }

    function renderCompare() {
        const el = $('#fz-compare'); if (!el) return;
        const items = compareItems();
        if (!items.length) { el.hidden = true; return; }
        el.hidden = false;
        const th = thresholds(), sorted = items.slice().sort((a, b) => a.ppm - b.ppm), rows = [];
        for (let i = 0; i < sorted.length; i++) for (let j = i + 1; j < sorted.length; j++) {
            const a = sorted[i], b = sorted[j], gap = b.ppm - a.ppm, x = gap / th.split_ppm;
            rows.push(`<tr><td data-l="Radio">${esc(a.label)}</td><td data-l="and">${esc(b.label)}</td><td class="n" data-l="Gap">${esc(gap.toFixed(4))} ppm</td><td class="n" data-l="At 2.4 GHz">${esc(fmtHz(gap * 2437))}</td>
                <td class="n" data-l="× threshold">${x >= 1 ? esc(x >= 100 ? Math.round(x).toLocaleString() : x.toFixed(1)) + '×' : esc(x.toFixed(2)) + '×'}</td>
                <td data-l="Verdict">${x >= 1 ? '<span class="fz-yes">✓ different crystals</span>' : '<span class="fz-no">✕ too close to tell apart</span>'}</td></tr>`);
        }
        const recv = new Set(items.map((i) => i.receiver).filter(Boolean));
        el.innerHTML = `<div class="fz-panel-h"><div><h3>Compare crystals</h3>
              <p>Forseti tells two crystals apart when they are more than ${th.split_ppm} ppm apart. The gap below is in multiples of that.</p></div>
              <button class="fz-btn ghost" data-act="cmp-clear">Clear</button></div>
            ${recv.size > 1 ? '<div class="fz-banner"><div>These were measured by different receivers, so their offsets differ by the receivers\' own error too.</div></div>' : ''}
            <div class="fz-chart"><h4>Where they sit<span>one shared axis</span></h4><canvas id="fz-cmp-axis"></canvas></div>
            <div class="fz-chart" style="margin-top:.6rem"><h4>Shape of each crystal<span id="fz-cmp-zoom-h">every panel the same width, around its own median</span></h4><canvas id="fz-cmp-zoom"></canvas></div>
            <div class="fz-chart" style="margin-top:.6rem"><h4>How steady<span>ppb from each one's own median over its history</span></h4><canvas id="fz-cmp-trace"></canvas></div>
            <div class="fz-tablewrap"><table class="fz-table"><thead><tr><th>Radio</th><th>Radio</th><th style="text-align:right">Gap</th><th style="text-align:right">At 2.4 GHz</th>
              <th style="text-align:right">× threshold</th><th>Verdict</th></tr></thead><tbody>${rows.join('') || '<tr><td colspan="6" class="fz-dim">Add a second radio to compare.</td></tr>'}</tbody></table></div>`;
        drawCompare();
    }

    function drawCompare() {
        const items = compareItems(); if (!items.length) return;
        const th = thresholds();
        // 1. shared axis
        let c = canvas('fz-cmp-axis');
        if (c) {
            const ctx = c.ctx, { w, h } = c, pad = { l: 20, r: 20, t: 26, b: 26 };
            ctx.clearRect(0, 0, w, h);
            const v = items.map((i) => i.ppm), lo0 = Math.min(...v), hi0 = Math.max(...v), padp = Math.max(0.3, (hi0 - lo0) * 0.12);
            const a = lo0 - padp, b = hi0 + padp, X = (p) => pad.l + (p - a) / (b - a) * (w - pad.l - pad.r), y0 = h - pad.b;
            const tk = ticks(a, b, Math.max(3, Math.floor(w / 120)));
            tk.vals.forEach((p) => { ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(X(p), pad.t); ctx.lineTo(X(p), y0); ctx.stroke(); text(ctx, tickLabel(p, tk.st), X(p), y0 + 15, C.dim, 10, 'center', 'alphabetic', MONO); });
            items.forEach((it) => {
                const kd = kdeOf(it);
                ctx.save(); ctx.shadowColor = it.col; ctx.shadowBlur = S.still ? 0 : 14;
                const px = (kd.hi - kd.lo) / (b - a) * (w - pad.l - pad.r);
                if (px > 4) {
                    ctx.beginPath(); ctx.moveTo(X(kd.lo), y0);
                    for (let i = 0; i < kd.ys.length; i++) ctx.lineTo(X(kd.lo + (kd.hi - kd.lo) * i / (kd.ys.length - 1)), y0 - kd.ys[i] * (y0 - pad.t - 22));
                    ctx.lineTo(X(kd.hi), y0); ctx.closePath(); ctx.fillStyle = it.col + '55'; ctx.fill();
                }
                ctx.strokeStyle = it.col; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(X(it.ppm), y0); ctx.lineTo(X(it.ppm), pad.t + 22); ctx.stroke(); ctx.restore();
            });
            const srt = items.slice().sort((p, q) => p.ppm - q.ppm);
            for (let i = 1; i < srt.length; i++) {   // gap rulers
                const p = srt[i - 1], q = srt[i], x1 = X(p.ppm), x2 = X(q.ppm), y = pad.t + 6 + (i % 2) * 12, gap = q.ppm - p.ppm;
                const ok = gap > th.split_ppm;
                ctx.strokeStyle = ok ? 'rgba(52,211,153,.75)' : C.alert; ctx.lineWidth = 1;
                ctx.beginPath(); ctx.moveTo(x1, y); ctx.lineTo(x2, y); ctx.moveTo(x1, y - 4); ctx.lineTo(x1, y + 4); ctx.moveTo(x2, y - 4); ctx.lineTo(x2, y + 4); ctx.stroke();
                const xm = gap / th.split_ppm;
                text(ctx, `${gap.toFixed(3)} ppm · ${xm >= 100 ? Math.round(xm).toLocaleString() : xm.toFixed(1)}×`, (x1 + x2) / 2, y - 3, ok ? '#a7f3d0' : '#fecdd3', 10, 'center', 'alphabetic', MONO);
            }
        }
        // 2. small multiples, same width each; on a narrow screen they go in rows of panels at least 150 px wide
        const ze = $('#fz-cmp-zoom'), gapPx = 12, PH = 150, n = items.length;
        const cols = ze ? clamp(Math.floor((ze.clientWidth + gapPx) / (150 + gapPx)), 1, Math.max(1, n)) : 1, nr = Math.ceil(n / cols);
        if (ze && ze.style.height !== (nr * PH + (nr - 1) * gapPx) + 'px') ze.style.height = (nr * PH + (nr - 1) * gapPx) + 'px';
        c = canvas('fz-cmp-zoom');
        if (c) {
            const ctx = c.ctx, { w } = c, h = PH, pw = (w - gapPx * (cols - 1)) / cols;
            ctx.clearRect(0, 0, w, c.h);
            const half = Math.max(0.15, ...items.map((i) => 1.2 * ((i.spread_ppb || 40) / 1000)), th.split_ppm * 1.5);
            items.forEach((it, idx) => {
                ctx.save(); ctx.translate(0, Math.floor(idx / cols) * (PH + gapPx));
                const x0 = (idx % cols) * (pw + gapPx), y0 = h - 22, kd = kdeOf(it);
                const X = (p) => x0 + 6 + (p - (it.ppm - half)) / (2 * half) * (pw - 12);
                ctx.fillStyle = 'rgba(2,6,23,.4)'; ctx.fillRect(x0, 0, pw, h);
                ctx.fillStyle = 'rgba(34,211,238,.07)'; ctx.fillRect(X(it.ppm - th.split_ppm), 14, X(it.ppm + th.split_ppm) - X(it.ppm - th.split_ppm), y0 - 14);
                ctx.save(); ctx.beginPath(); ctx.rect(x0, 0, pw, h); ctx.clip();
                ctx.beginPath(); ctx.moveTo(X(kd.lo), y0);
                for (let i = 0; i < kd.ys.length; i++) ctx.lineTo(X(kd.lo + (kd.hi - kd.lo) * i / (kd.ys.length - 1)), y0 - kd.ys[i] * (y0 - 26));
                ctx.lineTo(X(kd.hi), y0); ctx.closePath();
                ctx.fillStyle = it.col + '66'; ctx.strokeStyle = it.col; ctx.shadowColor = it.col; ctx.shadowBlur = S.still ? 0 : 10; ctx.fill(); ctx.stroke(); ctx.restore();
                text(ctx, fitText(ctx, it.label, pw - 10, 10), x0 + pw / 2, 11, '#cbd5e1', 10, 'center');
                text(ctx, `${sgn(it.ppm, 4)}`, x0 + pw / 2, h - 7, it.col, 10, 'center', 'alphabetic', MONO);
                if (pw >= 210) text(ctx, `±${half.toFixed(2)}`, x0 + pw - 6, h - 7, C.dim, 9, 'right', 'alphabetic', MONO);
                ctx.restore();
            });
            const hz = $('#fz-cmp-zoom-h'); if (hz) hz.textContent = `every panel ±${half.toFixed(2)} ppm around its own median`;
        }
        // 3. steadiness traces
        c = canvas('fz-cmp-trace');
        if (c) {
            const ctx = c.ctx, { w, h } = c, pad = { l: 46, r: 12, t: 10, b: 20 };
            ctx.clearRect(0, 0, w, h);
            const anySaved = items.some((i) => i.saved);
            const series = items.map((it) => {
                const hs = it.history || []; if (hs.length < 2) return null;
                const m = median(hs.map((p) => p[1])), t0 = hs[0][0];
                return { it, pts: hs.map((p) => [anySaved ? p[0] - t0 : p[0], (p[1] - m) * 1000]) };
            }).filter(Boolean);
            if (!series.length) return;
            const all = series.flatMap((s) => s.pts.map((p) => Math.abs(p[1])));
            const ym = Math.max(60, pct(all, 98) * 1.15);
            const tmin = Math.min(...series.map((s) => s.pts[0][0])), tmax = Math.max(...series.map((s) => s.pts[s.pts.length - 1][0]));
            const X = (t) => pad.l + (t - tmin) / ((tmax - tmin) || 1) * (w - pad.l - pad.r), Y = (d) => pad.t + (1 - (clamp(d, -ym, ym) + ym) / (2 * ym)) * (h - pad.t - pad.b);
            ticks(-ym, ym, 4).vals.forEach((d) => { ctx.strokeStyle = C.grid; ctx.beginPath(); ctx.moveTo(pad.l, Y(d)); ctx.lineTo(w - pad.r, Y(d)); ctx.stroke(); text(ctx, (d > 0 ? '+' : d < 0 ? MINUS : '') + Math.abs(d).toFixed(0), pad.l - 6, Y(d) + 3, C.dim, 9, 'right', 'alphabetic', MONO); });
            text(ctx, 'ppb', 4, pad.t + 8, C.dim, 9);
            (anySaved ? ticks(tmin, tmax, 5).vals : timeTicks(tmin, tmax, 5)).forEach((t) => text(ctx, anySaved ? (t / 3600).toFixed(t < 36000 ? 1 : 0) + ' h' : clock(t), X(t), h - 5, C.dim, 9, 'center'));
            series.forEach((s) => {
                ctx.strokeStyle = s.it.col; ctx.lineWidth = 1.5; ctx.globalAlpha = 0.9; ctx.beginPath();
                let prev = null;
                s.pts.forEach((p) => { if (prev == null || p[0] - prev > 900) ctx.moveTo(X(p[0]), Y(p[1])); else ctx.lineTo(X(p[0]), Y(p[1])); prev = p[0]; });
                ctx.stroke(); ctx.globalAlpha = 1;
            });
        }
    }

    // ------------------------------------------------------------------------------- library
    function renderLibrary() {
        const el = $('#fz-library'); if (!el) return;
        if (!S.library.length) { el.innerHTML = '<div class="fz-empty">Nothing saved yet. Select a radio and press “Save fingerprint”.</div>'; return; }
        const rs = radios(), serial = S.snap && S.snap.receiver && S.snap.receiver.serial, th = thresholds();
        el.innerHTML = `<div class="fz-lib">${S.library.map((e) => {
            const sameRx = !e.receiver || !serial || e.receiver === serial;
            let best = null;
            rs.forEach((r) => { const d = Math.abs(r.ppm - e.ppm); if (!best || d < best.d) best = { r, d }; });
            let match = '<div class="match">No radio measured right now.</div>';
            if (best) {
                const close = best.d <= th.enrolled_tol_ppm, same = best.r.bssid === e.bssid;
                match = `<div class="match${close && sameRx ? ' hit' : ''}">${close
                    ? `${same ? 'Same BSSID, same crystal now' : 'A crystal like this one is on the air now'}: <b>${esc(nameOf(best.r))}</b> (${esc(best.r.bssid)}), ${esc((best.d * 1000).toFixed(0))} ppb away.${same ? '' : ' Under another MAC address.'}`
                    : `Nearest radio now is ${esc((best.d).toFixed(3))} ppm away: no match within ${th.enrolled_tol_ppm} ppm.`}
                    ${sameRx ? '' : ' <i>Measured by another receiver.</i>'}</div>`;
            }
            const inCmp = S.compare.includes('lib:' + e.id);
            return `<div class="fz-libcard"><div class="top">${quartz('#a78bfa')}<div style="min-width:0"><div class="nm">${esc(e.ssid || 'hidden network')}</div>
                <div class="meta fz-mono">${esc(e.bssid)} · ch ${esc(e.channel)}</div></div></div>
                <div class="ppm">${esc(fmtPpm(e.ppm))} <span class="fz-dim" style="font-size:.75rem">${esc(fmtHz(e.offset_hz))}</span></div>
                <div class="meta">saved ${esc(dateStr(e.saved_at))} · jitter ${esc(fmtPpb(e.jitter_ppb))} · ${esc(e.frames)} beacons</div>
                ${e.note ? `<div class="note">“${esc(e.note)}”</div>` : ''}
                ${spark(e.history, '#a78bfa', 240, 22)}${match}
                <div class="row"><button class="fz-btn${inCmp ? ' on' : ''}" data-act="lib-compare" data-id="${esc(e.id)}">⇆ ${inCmp ? 'In compare' : 'Compare'}</button>
                  <button class="fz-btn ghost" data-act="lib-export" data-id="${esc(e.id)}">Export</button>
                  <button class="fz-btn danger" data-act="lib-delete" data-id="${esc(e.id)}">Delete</button></div></div>`;
        }).join('')}</div>`;
    }

    function renderTray() {
        const el = $('#fz-tray'); if (!el) return;
        const items = compareItems();
        if (!items.length) { el.hidden = true; return; }
        el.hidden = false;
        el.innerHTML = `<span class="lbl">Compare</span><span class="cnt">${items.length} to compare</span>${items.map((it) => `<span class="fz-tchip" style="--c:${it.col}"><span style="color:${it.col}">●</span>${esc(it.label)}
            <button data-act="cmp-remove" data-key="${esc(it.key)}" aria-label="remove">×</button></span>`).join('')}
            <button class="fz-btn primary" data-act="cmp-go" style="margin-left:auto">${items.length < 2 ? 'Add one more' : 'Show comparison'}</button>`;
    }

    // ------------------------------------------------------------------------------- actions
    function select(k) {
        S.sel = k; renderList(); renderDetail(); updateDomainTarget(); if (S.still) drawField();
    }
    function toggleCompare(k) {
        const i = S.compare.indexOf(k);
        if (i >= 0) S.compare.splice(i, 1);
        else { if (S.compare.length >= 4) { toast('Compare up to four at a time.', true); return; } S.compare.push(k); }
        renderCompare(); renderTray(); renderDetail(); renderLibrary();
    }

    function onClick(e) {
        const zb = e.target.closest('[data-zoom]');
        if (zb) { S.zoom = zb.dataset.zoom === '1'; S.root.querySelectorAll('[data-zoom]').forEach((b) => b.classList.toggle('on', b === zb)); updateDomainTarget(); if (S.still) drawField(); return; }
        const fb = e.target.closest('[data-f]');
        if (fb) { S.filter = fb.dataset.f; $('#fz-filter').querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === fb)); renderList(); return; }
        const sb = e.target.closest('[data-sel]');
        if (sb) { select(sb.dataset.sel); return; }
        const ab = e.target.closest('[data-act]');
        if (!ab || ab.disabled) return;
        const r = selected(), act = ab.dataset.act;
        if (act === 'measure' && r) measure(r);
        else if (act === 'unfocus') post('/api/forseti/focus', { clear: true }).then(() => { toast('Back to the normal rotation.'); refresh(true); }).catch((er) => toast(er.message, true));
        else if (act === 'enroll' && r) enrollDialog(r);
        else if (act === 'forget' && r) forgetDialog(r);
        else if (act === 'save' && r) saveDialog(r);
        else if (act === 'compare' && r) toggleCompare(keyOf(r));
        else if (act === 'lib-compare') toggleCompare('lib:' + ab.dataset.id);
        else if (act === 'lib-delete') deleteSaved(ab.dataset.id);
        else if (act === 'lib-export') exportSaved(ab.dataset.id);
        else if (act === 'cmp-remove') toggleCompare(ab.dataset.key);
        else if (act === 'cmp-clear') { S.compare = []; renderCompare(); renderTray(); renderDetail(); renderLibrary(); }
        else if (act === 'cmp-go') { const el = $('#fz-compare'); if (el && !el.hidden) el.scrollIntoView({ behavior: S.still ? 'auto' : 'smooth', block: 'start' }); }
        else if (act === 'v-more' && r) { S.vOpen = S.vOpen === keyOf(r) ? null : keyOf(r); renderDetail(); }
        else if (act === 'modal-close') closeModal();
    }

    async function measure(r) {
        try {
            await post('/api/forseti/focus', { channel: r.channel, minutes: 5 });
            toast(`Measuring channel ${r.channel} for 5 minutes.`);
            await refresh(true);
        } catch (er) { toast(er.message, true); }
    }

    function openModal(html) { $('#fz-dialog').innerHTML = html; $('#fz-modal').hidden = false; const i = $('#fz-dialog input'); if (i) i.focus(); }
    function closeModal() { $('#fz-modal').hidden = true; $('#fz-dialog').innerHTML = ''; }
    function dialogMsg(text, ok) { const m = $('#fz-dialog .msg'); if (m) { m.textContent = text; m.className = 'msg ' + (ok ? 'ok' : 'err'); } }

    function enrollDialog(r) {
        const now = Date.now() / 1000, recent = (r.beacons || []).filter((p) => p[0] >= now - 1800).map((p) => p[1]);
        const m = median(recent), far = recent.length ? recent.filter((v) => Math.abs(v - m) > 0.3).length / recent.length : 1;
        const lvl = levelOf(r.bssid);
        const checks = [
            [recent.length >= 30, `${recent.length} beacons in the last 30 minutes (30 needed)`],
            [recent.length >= 30 && far <= 0.05, recent.length ? `one steady crystal (${(far * 100).toFixed(0)}% of beacons off by over 0.3 ppm)` : 'one steady crystal'],
            [lvl !== 'likely' && lvl !== 'confirmed', lvl === 'likely' || lvl === 'confirmed' ? `Forseti reports a ${lvl} twin on this BSSID` : 'no twin reported on this BSSID'],
        ];
        const ok = checks.every((c) => c[0]);
        const again = !!(r.enrolled && r.enrolled.ppm != null);
        openModal(`<h3>${again ? `Register ${esc(nameOf(r))} again` : `Register ${esc(nameOf(r))} as yours`}</h3>
            ${again ? `<p>Forseti replaces the registered value (${esc(fmtPpm(r.enrolled.ppm))}, ${esc(r.enrolled.at ? 'from ' + dateStr(epoch(r.enrolled.at)) : 'earlier')})
               with what it measures now (${esc(fmtPpm(r.ppm))}). <b>Only do this if it is your own router</b> and no copy is on the air: a value
               registered from a copy would make the copy look like yours.</p>`
            : `<p>Forseti learns this crystal (${esc(fmtPpm(r.ppm))}) and its network name. After that, a second radio sending this BSSID
               or this name is reported to Watchtower. <b>Only register networks you own</b>, while no copy is on the air.</p>`}
            <ul class="fz-checks">${checks.map((c) => `<li class="${c[0] ? '' : 'bad'}">${esc(c[1])}</li>`).join('')}</ul>
            <label for="fz-enroll-name">Name</label><input type="text" id="fz-enroll-name" maxlength="48" value="${esc((again && r.enrolled.name) || r.ssid || '')}">
            <div class="msg"></div>
            <div class="foot"><button class="fz-btn ghost" data-act="modal-close">Cancel</button>
              <button class="fz-btn primary" id="fz-enroll-go" ${ok ? '' : 'disabled'}>${again ? 'Register again' : 'Register'}</button></div>`);
        const go = $('#fz-enroll-go');
        go.addEventListener('click', async () => {
            go.disabled = true; dialogMsg('Registering… (Forseti checks the last 30 minutes again)', true);
            try {
                const res = await post('/api/forseti/enroll', { bssid: r.bssid, name: $('#fz-enroll-name').value });
                dialogMsg(res.message || 'Registered.', true);
                await refresh(true); setTimeout(closeModal, 1400);
            } catch (er) { dialogMsg(er.message); go.disabled = false; }
        });
    }

    function forgetDialog(r) {
        openModal(`<h3>Unregister ${esc(nameOf(r))}?</h3>
            <p>Forseti forgets its fingerprint and network name. Copies of it are then only caught as an unknown second crystal on the
               same BSSID. Its recorded beacons stay.</p><div class="msg"></div>
            <div class="foot"><button class="fz-btn ghost" data-act="modal-close">Cancel</button><button class="fz-btn danger" id="fz-forget-go">Unregister</button></div>`);
        const go = $('#fz-forget-go');
        go.addEventListener('click', async () => {
            go.disabled = true;
            try { await post('/api/forseti/forget', { bssid: r.bssid }); await refresh(true); closeModal(); toast('Unregistered.'); }
            catch (er) { dialogMsg(er.message); go.disabled = false; }
        });
    }

    function saveDialog(r) {
        openModal(`<h3>Save ${esc(nameOf(r))}'s fingerprint</h3>
            <p>Keeps this crystal (${esc(fmtPpm(r.ppm))}, jitter ${esc(fmtPpb(r.jitter_ppb))}) and its ${esc(S.snap.window.hours)} h history, measured by this
               receiver, so you can recognise it later, even under another MAC address.</p>
            <label for="fz-save-note">Note (optional)</label><input type="text" id="fz-save-note" maxlength="120" placeholder="e.g. office AP, before the firmware update">
            <div class="msg"></div>
            <div class="foot"><button class="fz-btn ghost" data-act="modal-close">Cancel</button><button class="fz-btn primary" id="fz-save-go">Save</button></div>`);
        const go = $('#fz-save-go');
        go.addEventListener('click', async () => {
            go.disabled = true;
            try {
                await post('/api/forseti/library', { bssid: r.bssid, channel: r.channel, note: $('#fz-save-note').value });
                closeModal(); toast('Fingerprint saved.'); loadLibrary();
            } catch (er) { dialogMsg(er.message); go.disabled = false; }
        });
    }

    async function deleteSaved(id) {
        try {
            await api('/api/forseti/library/' + encodeURIComponent(id), { method: 'DELETE' });
            S.compare = S.compare.filter((k) => k !== 'lib:' + id);
            toast('Deleted.'); loadLibrary(); renderCompare(); renderTray();
        } catch (er) { toast(er.message, true); }
    }
    function exportSaved(id) {
        const e = S.library.find((x) => x.id === id); if (!e) return;
        const blob = new Blob([JSON.stringify(e, null, 2)], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob); a.download = `forseti-fingerprint-${(e.ssid || e.bssid).replace(/[^\w.-]+/g, '_')}.json`;
        document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    }

    // ------------------------------------------------------------------------------- loop
    function redrawStatic() { drawField(); drawScatter(); drawTrace(); drawOne(); drawPhasor(performance.now()); drawCompare(); }

    function frame(t) {
        S.raf = 0;
        if (!S.visible || S.still) return;
        if (document.hidden) { S.raf = requestAnimationFrame(frame); return; }
        if (t - S.lastFrame >= 33) {   // ~30 fps is plenty, and the Pi's CPU is decoding
            S.lastFrame = t;
            drawField(t); drawPhasor(t);
            const left = $('#fz-focus-left'), f = S.snap && S.snap.focus;
            if (left && f) left.textContent = fmtDur(Math.max(0, f.until - Date.now() / 1000));
        }
        S.raf = requestAnimationFrame(frame);
    }

    function schedule() {
        S.timers.forEach(clearTimeout); S.timers = [];
        const tick = async () => {
            if (!S.visible) return;
            const focusing = S.snap && S.snap.focus;
            try { await refresh(!!focusing); } catch (e) { /* shown in the banner */ }
            S.timers.push(setTimeout(tick, focusing ? 10000 : 30000));
        };
        S.timers.push(setTimeout(tick, 30000));
    }

    function stopWork() {
        S.timers.forEach(clearTimeout); S.timers = [];
        if (S.raf) cancelAnimationFrame(S.raf); S.raf = 0;
    }
    async function startWork() {
        try { await refresh(false); } catch (e) { /* banner */ }
        schedule();
        if (!S.raf && !S.still) S.raf = requestAnimationFrame(frame);
    }
    // Leaving the Network tab hides the view without calling hide(): pause then, resume on return.
    function watchVisibility() {
        if (S.io || !window.IntersectionObserver) return;
        S.io = new IntersectionObserver((entries) => {
            const on = entries.some((e) => e.isIntersecting);
            if (!S.visible) return;
            if (!on && !S.paused) { S.paused = true; stopWork(); }
            else if (on && S.paused) { S.paused = false; startWork(); }
        });
        S.io.observe(S.root);
    }
    async function show() {
        if (!S.built && !build()) return;
        S.visible = true; S.paused = false;
        watchVisibility();
        loadLibrary();
        await startWork();
    }
    function hide() {
        S.visible = false;
        stopWork();
    }

    window.ForsetiTab = { show, hide, _state: S };
})();
