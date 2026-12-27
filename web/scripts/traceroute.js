// Diagnostics -> Traceroute card. Engine: python/trace_route.py.
let _traceLast = null;

function traceProtocolChanged() {
    const proto = document.getElementById('trace-protocol').value;
    const port = document.getElementById('trace-port');
    port.classList.toggle('hidden', proto === 'icmp');
    port.placeholder = proto === 'udp' ? 'Port 33434' : 'Port 443';
    port.value = '';
}

// Many routers do not balance ICMP, so looking for parallel paths with it finds little.
function tracePathsChanged() {
    const proto = document.getElementById('trace-protocol');
    if (document.getElementById('trace-paths').checked && proto.value === 'icmp') {
        proto.value = 'udp';
        traceProtocolChanged();
    }
}

async function _traceFillIfaces(sel) {
    try {
        const d = await fetchAPI('/api/net/interfaces');
        (d.interfaces || []).forEach(i => {
            if (i.name === 'lo' || !((i.ipv4 || []).length || (i.ipv6 || []).length)) return;
            const o = document.createElement('option');
            o.value = i.name;
            o.textContent = i.name;
            sel.appendChild(o);
        });
    } catch (e) { /* auto still works */ }
}

function _traceHops(t) {
    const ms = (r) => r == null ? '<span class="text-gray-500">*</span>'
        : `<span class="${r > 150 ? 'text-red-400' : r > 60 ? 'text-yellow-400' : ''}">${r.toFixed(1)}</span>`;
    const mtu = {};
    ((t.mtu && t.mtu.drops) || []).forEach(d => { if (d.mtu) mtu[d.after_hop] = d.mtu; });
    const rows = t.hops.map(h => {
        const hosts = h.hosts.map(x => `<div><span class="font-mono" translate="no">${escapeHtml(x.ip)}</span>${
            x.name ? ` <div class="text-xs text-gray-400" translate="no">${escapeHtml(x.name)}</div>` : ''}${
            t.paths ? ` <span class="text-gray-500">${x.rtts.length}/${h.rtts.length}</span>` : ''}${
            x.labels.length ? ` <span class="text-sky-400">MPLS <span translate="no">${x.labels.map(l => l.label).join(' / ')}</span></span>` : ''}${
            x.error ? ` <span class="text-red-400">${escapeHtml(x.error)}</span>` : ''}</div>`).join('')
            || '<span class="text-gray-500">no answer</span>';
        const drop = mtu[h.hop] ? ` <span class="text-yellow-400">MTU ${mtu[h.hop]} from here</span>` : '';
        const heard = h.rtts.filter(r => r != null);
        const times = t.paths ? (heard.length ? ms(Math.min(...heard)) : ms(null))
            : h.rtts.map(ms).join('<span class="inline-block w-3"></span>');
        return `<tr class="border-t border-slate-800 align-top"><td class="px-3 py-1.5 text-gray-400">${h.hop}</td>
            <td class="px-3 py-1.5">${hosts}${drop}</td><td class="px-3 py-1.5 text-right font-mono">${times}</td></tr>`;
    }).join('');
    return `<div class="overflow-x-auto"><table class="min-w-full text-sm whitespace-nowrap"><thead>
        <tr class="text-left text-xs uppercase text-gray-500"><th class="px-3 py-1.5">Hop</th>
        <th class="px-3 py-1.5">Router</th><th class="px-3 py-1.5 text-right">${t.paths ? 'Best ms' : 'ms'}</th></tr>
        </thead><tbody>${rows}</tbody></table></div>`;
}

function _traceCard(t) {
    if (t.error) {
        return `<div class="mt-3 text-sm"><span class="font-semibold">IPv${t.family}</span>
            <span class="text-red-400">${escapeHtml(t.error)}</span></div>`;
    }
    const line = (cls, s) => `<p class="text-sm mt-2 ${cls}">${escapeHtml(s)}</p>`;
    const good = t.mtu && !t.mtu.note.includes('black hole');
    return `<div class="mt-3"><div class="text-sm mb-1"><span class="font-semibold">IPv${t.family}</span>
        <span class="font-mono" translate="no">${escapeHtml(t.ip)}</span>
        <span class="text-gray-400">${t.protocol.toUpperCase()}${t.port ? ' ' + t.port : ''}</span>
        <span class="${t.reached ? 'text-green-400' : 'text-yellow-400'}">${t.reached ? 'reached' : 'not reached'}</span></div>
        ${_traceHops(t)}${t.tcp_port ? line('text-gray-400', 'TCP port ' + t.port + ' is ' + t.tcp_port + '.') : ''}${
        t.note ? line('text-yellow-400', t.note) : ''}${
        t.mtu ? line(good ? 'text-gray-400' : 'text-red-400', t.mtu.note) : ''}</div>`;
}

async function runTraceroute() {
    const el = (id) => document.getElementById(id);
    const target = (el('trace-target').value || '').trim();
    const box = el('trace-table'), pre = el('trace-results');
    if (!target) { el('trace-target').focus(); return; }
    const btn = el('trace-run');
    if (btn.disabled) return;                       // Enter pressed twice
    _ndBusy(btn, true, 'Tracing');
    pre.classList.add('hidden');
    box.classList.remove('hidden');
    box.innerHTML = `<p class="text-sm text-gray-400">Tracing the path to <span translate="no">${escapeHtml(target)}</span>…</p>`;
    _traceLast = null;
    try {
        const d = await postAPI('/api/net/traceroute', {
            target, family: el('trace-family').value, protocol: el('trace-protocol').value,
            port: parseInt(el('trace-port').value, 10) || null, interface: el('trace-iface').value,
            paths: el('trace-paths').checked, mtu: el('trace-mtu').checked, names: el('trace-names').checked,
        });
        if (!d.success) {
            box.innerHTML = d.missing_tool ? _ndMissingTool(d, 'runTraceroute')
                : `<p class="text-sm text-red-400">${escapeHtml(d.error || 'Trace failed.')}</p>`;
            return;
        }
        pre.textContent = d.output;
        if (!d.traces) {                            // no raw sockets here: plain traceroute output
            box.classList.add('hidden');
            pre.classList.remove('hidden');
            return;
        }
        _traceLast = { target, traces: d.traces };
        const b = 'class="bg-slate-700 hover:bg-slate-600 text-gray-200 px-3 py-1.5 rounded text-sm"';
        box.innerHTML = d.traces.map(_traceCard).join('') + `<div class="flex gap-2 mt-3">
            <button ${b} onclick="document.getElementById('trace-results').classList.toggle('hidden')">Plain text</button>
            <button ${b} onclick="exportTraceCsv()">Export CSV</button></div>`;
    } catch (e) {
        box.innerHTML = '<p class="text-sm text-red-400">Failed: ' + escapeHtml(e.message) + '</p>';
    } finally {
        _ndBusy(btn, false);
    }
}

function exportTraceCsv() {
    if (!_traceLast) return;
    const rows = [];
    _traceLast.traces.filter(t => !t.error).forEach(t => t.hops.forEach(h =>
        (h.hosts.length ? h.hosts : [{ rtts: [], labels: [] }]).forEach(x => rows.push([
            t.target, t.ip, 'IPv' + t.family, t.protocol, t.port, h.hop, x.ip, x.name, h.rtts.length, x.rtts.length,
            x.rtts.length ? Math.min(...x.rtts) : '', x.rtts.length ? Math.max(...x.rtts) : '',
            x.labels.map(l => l.label).join(' '), x.error]))));
    _ndDownloadCsv('traceroute_' + _traceLast.target.replace(/[^a-z0-9.-]/gi, '_'),
        ['Target', 'Target IP', 'IP version', 'Protocol', 'Port', 'Hop', 'Router', 'Name', 'Probes', 'Answers',
            'Best ms', 'Worst ms', 'MPLS labels', 'Error'], rows);
}

(function () {
    const sel = document.getElementById('trace-iface');
    if (!sel) return;
    new IntersectionObserver((seen, obs) => {       // once, when the card is first on screen
        if (!seen.some(s => s.isIntersecting)) return;
        obs.disconnect();
        _traceFillIfaces(sel);
    }).observe(sel);
})();
