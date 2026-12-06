/* JamFi 2.0 Dashboard — zero external dependencies, relative /api & /ws URLs (proxy-safe). */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = {
    token: '',
    mock: false,
    ws: null,
    wsRetry: 0,
    snapshot: { aps: [], clients: [], congestion: [], ap_count: 0, client_count: 0 },
    session: { status: 'idle', results: [], recent_events: [], scheduler: {} },
    scanRunning: false,
    allowBssids: new Set(),
    allowEssids: new Set(),
    denyBssids: new Set(),
    bandFilter: 'all',
    seenEventKeys: new Set(),
    localEvents: [],
    interfaces: [],
  };

  function esc(value) {
    return String(value ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function apiHeaders(json = false) {
    const h = {};
    if (state.token) h['X-JamFi-Token'] = state.token;
    if (json) h['Content-Type'] = 'application/json';
    return h;
  }

  function withToken(url) {
    if (!state.token) return url;
    return url + (url.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
  }

  async function api(path, options = {}) {
    const opts = { ...options, headers: { ...apiHeaders(Boolean(options.body)), ...(options.headers || {}) } };
    const resp = await fetch(path, opts);
    if (resp.status === 401) {
      showAuth('Session token rejected — please unlock again.');
      throw new Error('Unauthorized');
    }
    if (!resp.ok) {
      let detail = `${resp.status} ${resp.statusText}`;
      try {
        const body = await resp.json();
        if (body.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
      } catch (_) { /* non-JSON */ }
      throw new Error(detail);
    }
    return resp.json();
  }

  function showBanner(msg, isError = true) {
    const el = $('banner-msg');
    if (!msg) { el.classList.add('hidden'); return; }
    el.textContent = msg;
    el.style.background = isError ? 'rgba(251,113,133,.1)' : 'rgba(52,211,153,.1)';
    el.style.borderColor = isError ? 'rgba(251,113,133,.35)' : 'rgba(52,211,153,.35)';
    el.style.color = isError ? '#fecdd3' : '#a7f3d0';
    el.classList.remove('hidden');
    clearTimeout(showBanner._t);
    showBanner._t = setTimeout(() => el.classList.add('hidden'), 8000);
  }

  function showAuth(err = '') {
    $('auth-overlay').classList.remove('hidden');
    $('auth-error').textContent = err;
    setTimeout(() => $('token-input').focus(), 50);
  }

  function sparkSvg(history, power) {
    const vals = (history && history.length ? history : (power != null ? [power] : [])).slice(-12);
    if (!vals.length) return '';
    const w = 44, h = 16;
    const lo = Math.min(...vals, -90), hi = Math.max(...vals, -30);
    const span = Math.max(6, hi - lo);
    const pts = vals.map((v, i) => {
      const x = vals.length === 1 ? w / 2 : (i / (vals.length - 1)) * (w - 2) + 1;
      const y = h - 2 - ((v - lo) / span) * (h - 4);
      return `${x.toFixed(1)},${Math.max(1, Math.min(h - 1, y)).toFixed(1)}`;
    }).join(' ');
    const color = power >= -60 ? '#34d399' : power >= -72 ? '#38bdf8' : '#fbbf24';
    return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><polyline fill="none" stroke="${color}" stroke-width="1.6" points="${pts}"/></svg>`;
  }

  function pmfBadge(sec) {
    const pmf = sec.pmf || 'unknown';
    if (pmf === 'required') return '<span class="badge b-green">PMF Required</span>';
    if (pmf === 'capable') return '<span class="badge b-cyan">PMF Capable</span>';
    if (pmf === 'disabled') return '<span class="badge b-amber">No PMF</span>';
    return '<span class="badge b-dim">PMF ?</span>';
  }

  function secBadge(sec) {
    const t = sec.security || 'UNKNOWN';
    let cls = 'b-dim';
    if (t === 'OPEN' || t === 'WEP') cls = 'b-red';
    else if (t === 'WPA3') cls = 'b-green';
    else if (t === 'WPA2/WPA3' || t === 'OWE') cls = 'b-cyan';
    else if (t === 'WPA' || sec.has_legacy) cls = 'b-amber';
    const warns = [];
    if (sec.wps) warns.push('<span class="chip-warn" title="WPS enabled — disable in AP settings">WPS!</span>');
    if (sec.has_legacy && t !== 'WEP') warns.push('<span class="chip-warn" title="Legacy TKIP cipher">TKIP</span>');
    return `<span class="badge ${cls}">${esc(t)}</span>${warns.join('')}`;
  }

  function verdictBadge(res) {
    if (!res) return '<span class="muted">—</span>';
    const v = res.verdict || 'pending';
    const map = {
      vulnerable: ['b-red', 'Vulnerable'],
      partially_protected: ['b-amber', 'Partial PMF'],
      protected: ['b-green', 'Protected'],
      not_applicable: ['b-dim', 'N/A'],
      inconclusive: ['b-purple', 'Inconclusive'],
      pending: ['b-cyan', 'Testing…'],
    };
    const [cls, label] = map[v] || ['b-dim', v];
    const hs = (res.handshake_clients && res.handshake_clients.length) ? ' 🔑' : '';
    const lat = res.mean_reconnect_s != null ? ` <span class="muted">${esc(res.mean_reconnect_s)}s</span>` : '';
    return `<span class="badge ${cls}" title="${esc((res.notes || []).join(' '))}">${esc(label)}${hs}</span>${lat}`;
  }

  function filteredAps() {
    const q = $('filter-q').value.trim().toLowerCase();
    const secF = $('filter-sec').value;
    const sortBy = $('sort-by').value;
    let aps = (state.snapshot.aps || []).filter((ap) => {
      if (state.bandFilter !== 'all' && ap.band !== state.bandFilter) return false;
      if (q && !`${ap.display_essid} ${ap.bssid} ${ap.vendor || ''}`.toLowerCase().includes(q)) return false;
      const sec = ap.security || {};
      if (secF === 'open' && !(sec.security === 'OPEN' || sec.security === 'OWE')) return false;
      if (secF === 'legacy' && !(sec.security === 'WEP' || sec.security === 'WPA' || sec.has_legacy)) return false;
      if (secF === 'wpa2' && sec.security !== 'WPA2') return false;
      if (secF === 'wpa3' && !['WPA3', 'WPA2/WPA3'].includes(sec.security)) return false;
      if (secF === 'pmf-missing' && sec.pmf === 'required') return false;
      if (secF === 'scope' && !isInScope(ap)) return false;
      return true;
    });
    const cmp = {
      power: (a, b) => (b.power_dbm ?? -100) - (a.power_dbm ?? -100),
      clients: (a, b) => (b.client_count || 0) - (a.client_count || 0) || (b.power_dbm ?? -100) - (a.power_dbm ?? -100),
      channel: (a, b) => String(a.band).localeCompare(String(b.band)) || (a.channel || 0) - (b.channel || 0),
      essid: (a, b) => String(a.display_essid).localeCompare(String(b.display_essid)),
    }[sortBy];
    return aps.sort(cmp);
  }

  function matchesEssid(essid, pattern) {
    const rx = new RegExp('^' + pattern.split('*').map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$', 'i');
    return rx.test(essid || '');
  }

  function isInScope(ap) {
    if (state.allowBssids.has(ap.bssid)) return true;
    for (const pat of state.allowEssids) if (ap.essid && matchesEssid(ap.essid, pat)) return true;
    return false;
  }

  function renderAps() {
    const resultsByBssid = {};
    for (const r of state.session.results || []) {
      if (!resultsByBssid[r.bssid] || (r.reconnect_count || 0) >= (resultsByBssid[r.bssid].reconnect_count || 0)) {
        resultsByBssid[r.bssid] = r;
      }
    }
    const aps = filteredAps();
    $('ap-shown').textContent = `${aps.length}/${(state.snapshot.aps || []).length}`;
    const tbody = $('ap-tbody');
    if (!aps.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="muted pad">No networks match. Click <b>Scan</b> to discover nearby APs.</td></tr>';
      return;
    }
    tbody.innerHTML = aps.map((ap) => {
      const scoped = isInScope(ap);
      const denied = state.denyBssids.has(ap.bssid);
      const pwr = ap.power_dbm;
      const sigColor = pwr == null ? '#64748b' : pwr >= -58 ? '#34d399' : pwr >= -70 ? '#38bdf8' : pwr >= -80 ? '#fbbf24' : '#fb7185';
      const clients = ap.client_count || 0;
      return `<tr data-bssid="${esc(ap.bssid)}" class="${scoped ? 'in-scope' : ''}">
        <td><input type="checkbox" class="scope-check" data-bssid="${esc(ap.bssid)}" ${scoped ? 'checked' : ''} ${denied ? 'disabled title="Blocked by denylist"' : ''}></td>
        <td><div class="essid" title="${esc(ap.display_essid)}">${esc(ap.display_essid)}</div><div class="bssid mono">${esc(ap.bssid)}</div></td>
        <td class="small">${esc(ap.vendor || '—')}</td>
        <td class="mono small">${esc(ap.band_label || '?')}<br><span class="muted">ch ${esc(ap.channel || '?')}</span></td>
        <td><div class="sig-cell"><span class="mono" style="color:${sigColor}">${pwr != null ? esc(pwr) : '—'}</span>${sparkSvg(ap.signal_history, pwr)}</div></td>
        <td class="num"><button class="cli-btn" data-clients="${esc(ap.bssid)}" title="View associated stations">${clients}</button></td>
        <td>${secBadge(ap.security || {})}</td>
        <td>${pmfBadge(ap.security || {})}</td>
        <td>${verdictBadge(resultsByBssid[ap.bssid])}</td>
      </tr>`;
    }).join('');
  }

  function renderKpis() {
    const snap = state.snapshot;
    const sess = state.session;
    $('kpi-aps').textContent = snap.ap_count ?? (snap.aps || []).length;
    $('kpi-clients').textContent = snap.client_count ?? (snap.clients || []).length;
    $('kpi-clients-sub').textContent = `Stations (${snap.associated_client_count ?? 0} associated)`;
    const scopedCount = (snap.aps || []).filter(isInScope).length;
    $('kpi-scope').textContent = scopedCount;
    $('kpi-pkts').textContent = (sess.total_packets_sent || 0).toLocaleString();
    const hsClients = new Set();
    let prot = 0, vuln = 0;
    for (const r of sess.results || []) {
      for (const c of r.handshake_clients || []) hsClients.add(`${r.bssid}:${c}`);
      if (r.verdict === 'protected') prot += 1;
      if (r.verdict === 'vulnerable' || r.verdict === 'partially_protected') vuln += 1;
    }
    $('kpi-hs').textContent = hsClients.size;
    $('kpi-verdicts').innerHTML = `<span style="color:#34d399">${prot}</span> / <span style="color:#fb7185">${vuln}</span>`;
  }

  function renderScope() {
    const box = $('scope-chips');
    const chips = [];
    for (const b of [...state.allowBssids].sort()) {
      const ap = (state.snapshot.aps || []).find(a => a.bssid === b);
      const label = ap ? `${ap.display_essid} (${b.slice(-8)})` : b;
      chips.push(`<span class="chip" title="${esc(b)}">${esc(label)}<button data-unscope="${esc(b)}" title="Remove">✕</button></span>`);
    }
    for (const p of [...state.allowEssids].sort()) {
      chips.push(`<span class="chip">ESSID: ${esc(p)}<button data-unessid="${esc(p)}" title="Remove">✕</button></span>`);
    }
    box.innerHTML = chips.length ? chips.join('') : '<span class="muted small">No targets selected — tick Scope on your own APs.</span>';

    const scopedAps = (state.snapshot.aps || []).filter(isInScope);
    const pmfReq = scopedAps.filter(a => (a.security || {}).pmf === 'required');
    const openAps = scopedAps.filter(a => ['OPEN', 'OWE'].includes((a.security || {}).security));
    const notices = [];
    if (pmfReq.length) notices.push(`🛡 ${pmfReq.length} selected AP(s) require PMF: deauth is expected to be ignored — test will verify protection.`);
    if (openAps.length) notices.push(`ℹ ${openAps.length} selected AP(s) are Open/OWE: deauth resilience is N/A (see report for encryption findings).`);
    const noticeEl = $('pmf-notice');
    noticeEl.innerHTML = notices.map(esc).join('<br>');
    noticeEl.classList.toggle('hidden', !notices.length);

    updateArmState();
  }

  function updateArmState() {
    const running = ['running', 'stopping'].includes(state.session.status);
    const hasScope = state.allowBssids.size > 0 || state.allowEssids.size > 0;
    const armed = $('auth-check').checked && $('auth-text').value.trim() === 'AUTHORIZE';
    $('btn-start').disabled = running || !hasScope || !armed;
    $('btn-stop').disabled = !running;
  }

  function renderSession() {
    const sess = state.session;
    const st = sess.status || 'idle';
    const pill = $('audit-status');
    pill.textContent = st.toUpperCase();
    pill.className = `pill ${st === 'stopping' ? 'running' : st}`;
    const total = (sess.elapsed_s || 0) + (sess.remaining_s || 0);
    const active = ['running', 'stopping'].includes(st);
    $('budget-wrap').classList.toggle('hidden', !(active || sess.elapsed_s > 0));
    const pct = total > 0 ? Math.min(100, ((sess.elapsed_s || 0) / total) * 100) : (sess.elapsed_s > 0 ? 100 : 0);
    $('budget-fill').style.width = `${pct}%`;
    $('budget-label').textContent = sess.session_id
      ? `${sess.session_id} · ${(sess.elapsed_s || 0).toFixed(1)}s elapsed${sess.remaining_s ? ` · ${(sess.remaining_s).toFixed(0)}s left` : ''}`
      : '';

    $('btn-scan').disabled = state.scanRunning || active;
    $('btn-scan').textContent = state.scanRunning ? 'Scanning…' : 'Scan';

    const ads = (sess.scheduler && sess.scheduler.adapters) || [];
    $('adapters-box').innerHTML = ads.length ? ads.map((ad) => `
      <div class="adapter-row ${ad.degraded ? 'degraded' : ''}">
        <strong class="mono">${esc(ad.name)}</strong>
        <span class="badge ${ad.degraded ? 'b-red' : 'b-cyan'}">${esc(ad.current_band)} · ch ${esc(ad.current_channel ?? '?')}</span>
        <div class="stats">hops ${ad.hops} · bursts ${ad.bursts} · pkts ${ad.packets_sent}${ad.last_error ? ` · ⚠ ${esc(ad.last_error)}` : ''}</div>
      </div>`).join('') : '<span class="muted small">Idle — start a scan or audit.</span>';

    updateArmState();
    renderKpis();
    renderAps();
  }

  function renderCongestion() {
    const rows = state.snapshot.congestion || [];
    const maxVal = Math.max(1, ...rows.map(r => Math.max(r.aps, r.clients)));
    $('congestion-chart').innerHTML = rows.length ? rows.map((r) => `
      <div class="ch-row" title="${r.aps} APs, ${r.clients} clients">
        <span class="mono muted">${esc(r.band.replace(' GHz', 'G'))} ch${r.channel || '?'}</span>
        <div class="ch-bars">
          <div class="ch-bar-ap" style="width:${(r.aps / maxVal) * 100}%"></div>
          <div class="ch-bar-cli" style="width:${(r.clients / maxVal) * 100}%"></div>
        </div>
        <span class="mono num">${r.aps}/${r.clients}</span>
      </div>`).join('') : '<span class="muted small">Run a scan to populate channel utilization.</span>';
  }

  function eventKey(ev) {
    return `${ev.ts}|${ev.kind}|${ev.bssid || ''}|${ev.client_mac || ''}|${ev.sent || ''}|${ev.message || ''}`;
  }

  function formatEvent(ev) {
    const t = (ev.ts || '').includes('T') ? ev.ts.split('T')[1].slice(0, 8) : (ev.ts || '').slice(11, 19);
    const kind = ev.kind || 'info';
    let msg = '';
    if (kind === 'burst') msg = `ch ${ev.channel ?? '?'} · ${ev.sent ?? 0} ${ev.frame_type || ''} → ${ev.client_mac || 'broadcast'} (${ev.adapter || ''})`;
    else if (kind === 'scope') msg = `${ev.allowed ? '✓ allowlisted' : '✕ blocked'} ${ev.essid || ''} — ${ev.reason || ''}`;
    else if (kind === 'verdict') msg = `${ev.bssid || ''} → ${ev.label || ''}`;
    else if (kind === 'handshake') msg = `🔑 4-way handshake ${ev.messages || ''} · ${ev.client_mac || ''} @ ${ev.bssid || ''}`;
    else if (kind === 'disconnect') msg = `${ev.client_mac || 'broadcast'} @ ${ev.bssid || ''} (${ev.frame || ''} reason ${ev.reason ?? '?'})`;
    else if (kind === 'reassoc' || kind === 'assoc') msg = `${ev.client_mac || ''} → ${ev.bssid || ''}`;
    else msg = `${ev.bssid || ''} ${ev.client_mac || ''} ${ev.message || ev.label || ev.error || JSON.stringify(ev)}`;
    return `<div class="ev"><span class="ev-time">${esc(t)}</span><span class="ev-kind ev-${esc(kind)}">${esc(kind)}</span><span>${esc(msg)}</span></div>`;
  }

  function pushEvents(events, reset = false) {
    if (reset) {
      state.localEvents = [];
      state.seenEventKeys.clear();
    }
    const log = $('event-log');
    const atBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
    let added = 0;
    for (const ev of events) {
      const k = eventKey(ev);
      if (state.seenEventKeys.has(k)) continue;
      state.seenEventKeys.add(k);
      state.localEvents.push(ev);
      added += 1;
    }
    if (added) {
      if (state.localEvents.length === added) log.innerHTML = '';
      const html = state.localEvents.slice(- added).map(formatEvent).join('');
      log.insertAdjacentHTML('beforeend', html);
      while (log.children.length > 400) log.removeChild(log.firstChild);
      if (atBottom) log.scrollTop = log.scrollHeight;
      $('event-count').textContent = state.localEvents.length;
    }
  }

  function applySnapshot(snap) {
    state.snapshot = snap || state.snapshot;
    renderKpis();
    renderAps();
    renderScope();
    renderCongestion();
  }

  function applyStatus(data) {
    state.scanRunning = Boolean(data.scan_running);
    if (data.scan_error) showBanner(`Scan error: ${data.scan_error}`);
    if (data.session) state.session = data.session;
    if (data.session && data.session.recent_events) pushEvents(data.session.recent_events);
    $('ambient-toggle').checked = Boolean(data.ambient_live);
    renderSession();
  }

  function connectWs() {
    if (state.ws) { try { state.ws.close(); } catch (_) { /* ignore */ } }
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const url = `${proto}${location.host}/ws${state.token ? '?token=' + encodeURIComponent(state.token) : ''}`;
    const ws = new WebSocket(url);
    state.ws = ws;
    ws.onopen = () => {
      state.wsRetry = 0;
      $('ws-dot').className = 'ws-dot on';
      $('ws-label').textContent = 'Live';
    };
    ws.onmessage = (m) => {
      let msg;
      try { msg = JSON.parse(m.data); } catch (_) { return; }
      if (msg.type === 'hello') {
        applySnapshot(msg.data.snapshot);
        applyStatus(msg.data);
        $('version').textContent = msg.data.version || '2.0';
      } else if (msg.type === 'snapshot') {
        applySnapshot(msg.data);
      } else if (msg.type === 'status') {
        applyStatus(msg.data);
      } else if (msg.type === 'event') {
        pushEvents([msg.data]);
        if (msg.data.kind === 'finished') {
          loadSessions();
          showBanner(`Audit ${msg.data.session_id} ${msg.data.status}. Reports are ready below.`, false);
        }
      }
    };
    ws.onclose = (ev) => {
      $('ws-dot').className = 'ws-dot off';
      $('ws-label').textContent = 'Reconnecting…';
      if (ev.code === 4401) { showAuth('Invalid token.'); return; }
      const delay = Math.min(8000, 500 * Math.pow(2, state.wsRetry++));
      setTimeout(connectWs, delay);
    };
  }

  async function loadInterfaces() {
    const data = await api('/api/interfaces');
    state.interfaces = data.interfaces || [];
    const scanSel = $('scan-iface');
    const adSel = $('audit-adapters');
    scanSel.innerHTML = state.interfaces.map(i => `<option value="${esc(i.name)}">${esc(i.name)}</option>`).join('');
    adSel.innerHTML = state.interfaces.map((i, idx) => `<option value="${esc(i.name)}" ${state.mock ? 'selected' : idx === 0 ? 'selected' : ''}>${esc(i.name)}</option>`).join('');
  }

  async function loadConfig() {
    const cfg = await api('/api/config');
    $('scan-duration').value = Math.min(cfg.scan.duration || 5, 15);
    $('scan-band').value = cfg.scan.band || 'all';
    $('sort-by').value = cfg.scan.sort_by || 'power';
    $('audit-backend').value = cfg.audit.backend || 'aireplay';
    $('audit-frame').value = cfg.audit.frame_type || 'deauth';
    $('audit-duration').value = cfg.audit.max_duration || 30;
    $('audit-maxpkts').value = cfg.audit.max_packets_per_target || 1000;
    (cfg.safety.deny_bssids || []).forEach(b => state.denyBssids.add(b.toUpperCase()));
  }

  async function loadSessions() {
    try {
      const data = await api('/api/sessions?limit=8');
      const list = $('sessions-list');
      if (!data.sessions || !data.sessions.length) {
        list.innerHTML = '<div class="muted small">No recorded sessions yet.</div>';
        return;
      }
      list.innerHTML = data.sessions.map((s) => {
        const verdicts = (s.results || []).map(r => r.verdict);
        const summary = verdicts.length
          ? `${verdicts.filter(v => v === 'protected').length}🛡 ${verdicts.filter(v => v === 'vulnerable' || v === 'partially_protected').length}⚠`
          : `${s.packets || 0} pkts`;
        return `<div class="session-item" data-sid="${esc(s.session_id)}" title="Open HTML report for ${esc(s.session_id)}">
          <div><div class="mono">${esc(s.session_id)}</div><div class="muted small">${esc((s.started_at || '').replace('T', ' ').slice(0, 19))} · ${s.mock ? 'mock' : 'live'}</div></div>
          <span class="badge b-dim">${esc(summary)}</span>
        </div>`;
      }).join('');
    } catch (_) { /* ignore transient */ }
  }

  function openClientsDrawer(bssid = null) {
    const ap = bssid ? (state.snapshot.aps || []).find(a => a.bssid === bssid) : null;
    const clients = (state.snapshot.clients || []).filter(c => !bssid || c.bssid === bssid);
    $('drawer-title').textContent = ap ? `Stations on ${ap.display_essid} (${ap.bssid})` : `All Stations (${clients.length})`;
    const body = $('drawer-body');
    if (!clients.length) {
      body.innerHTML = '<p class="muted pad">No stations observed for this selection.</p>';
    } else {
      body.innerHTML = `<table class="data-table"><thead><tr>
        <th>Station MAC</th><th>Vendor</th><th>Associated BSSID</th><th>dBm</th><th>Packets</th><th>Client PMF</th><th>Probed ESSIDs</th><th></th>
        </tr></thead><tbody>${clients.map(c => `<tr>
          <td class="mono">${esc(c.mac)} ${c.randomized_mac ? '<span class="badge b-purple" title="Locally administered / randomized MAC">RAND</span>' : ''}</td>
          <td>${esc(c.vendor || '—')}</td>
          <td class="mono small">${esc(c.bssid || '(not associated)')}</td>
          <td class="num mono">${c.power_dbm ?? '—'}</td>
          <td class="num mono">${esc(c.packets)}</td>
          <td>${c.pmf_capable === true ? '<span class="badge b-green">PMF</span>' : c.pmf_capable === false ? '<span class="badge b-amber">No PMF</span>' : '<span class="muted">?</span>'}</td>
          <td class="small">${esc((c.probed_essids || []).join(', ') || '—')}</td>
          <td>${c.bssid ? `<button class="btn tiny ghost" data-target-client="${esc(c.mac)}" data-client-ap="${esc(c.bssid)}">Target client</button>` : ''}</td>
        </tr>`).join('')}</tbody></table>`;
    }
    $('drawer-overlay').classList.remove('hidden');
  }

  function bindEvents() {
    $('auth-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      state.token = $('token-input').value.trim();
      sessionStorage.setItem('jamfi_token', state.token);
      try {
        await api('/api/snapshot');
        $('auth-overlay').classList.add('hidden');
        await bootData();
        connectWs();
      } catch (err) {
        showAuth(err.message);
      }
    });

    $('ap-tbody').addEventListener('click', (e) => {
      const check = e.target.closest('.scope-check');
      if (check) {
        const b = check.dataset.bssid;
        if (check.checked) state.allowBssids.add(b); else state.allowBssids.delete(b);
        renderAps(); renderScope(); renderKpis();
        return;
      }
      const cliBtn = e.target.closest('[data-clients]');
      if (cliBtn) { openClientsDrawer(cliBtn.dataset.clients); return; }
      const row = e.target.closest('tr[data-bssid]');
      if (row) openClientsDrawer(row.dataset.bssid);
    });

    $('scope-chips').addEventListener('click', (e) => {
      const u = e.target.closest('[data-unscope]');
      if (u) { state.allowBssids.delete(u.dataset.unscope); renderAps(); renderScope(); renderKpis(); return; }
      const ue = e.target.closest('[data-unessid]');
      if (ue) { state.allowEssids.delete(ue.dataset.unessid); renderAps(); renderScope(); renderKpis(); }
    });

    $('essid-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const val = $('allow-essid-input').value.trim();
      if (val) { state.allowEssids.add(val); $('allow-essid-input').value = ''; renderAps(); renderScope(); renderKpis(); }
    });

    $('filter-q').addEventListener('input', renderAps);
    $('filter-sec').addEventListener('change', renderAps);
    $('sort-by').addEventListener('change', renderAps);
    $('band-seg').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-band]');
      if (!btn) return;
      state.bandFilter = btn.dataset.band;
      document.querySelectorAll('#band-seg button').forEach(b => b.classList.toggle('active', b === btn));
      renderAps();
    });

    $('auth-check').addEventListener('change', updateArmState);
    $('auth-text').addEventListener('input', updateArmState);

    $('btn-scan').addEventListener('click', async () => {
      try {
        showBanner('');
        await api('/api/scan', {
          method: 'POST',
          body: JSON.stringify({
            interface: $('scan-iface').value || null,
            band: $('scan-band').value,
            duration: Number($('scan-duration').value) || 5,
            live: !state.mock,
          }),
        });
        state.scanRunning = true;
        renderSession();
      } catch (err) { showBanner(err.message); }
    });

    $('ambient-toggle').addEventListener('change', async (e) => {
      try { await api('/api/live', { method: 'POST', body: JSON.stringify({ enabled: e.target.checked }) }); }
      catch (err) { showBanner(err.message); e.target.checked = false; }
    });

    $('btn-start').addEventListener('click', async () => {
      try {
        showBanner('');
        const adapters = [...$('audit-adapters').selectedOptions].map(o => o.value);
        const res = await api('/api/audit/start', {
          method: 'POST',
          body: JSON.stringify({
            allow_bssids: [...state.allowBssids],
            allow_essids: [...state.allowEssids],
            adapters,
            client_mac: $('audit-client').value.trim() || null,
            duration_s: Number($('audit-duration').value) || 30,
            max_packets: Number($('audit-maxpkts').value) || 1000,
            backend: $('audit-backend').value,
            frame_type: $('audit-frame').value,
            confirm_authorization: $('auth-check').checked,
            confirmation_text: $('auth-text').value.trim(),
          }),
        });
        pushEvents([], true);
        showBanner(`Started ${res.session_id} on ${res.targets.length} target(s).`, false);
        $('auth-text').value = '';
        $('auth-check').checked = false;
        const sess = await api('/api/session');
        state.session = sess;
        renderSession();
      } catch (err) { showBanner(err.message); }
    });

    $('btn-stop').addEventListener('click', async () => {
      try { await api('/api/audit/stop', { method: 'POST' }); }
      catch (err) { showBanner(err.message); }
    });

    document.querySelectorAll('[data-report]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const fmt = btn.dataset.report;
        const sid = state.session && state.session.session_id && !['running', 'stopping'].includes(state.session.status)
          ? `&session_id=${encodeURIComponent(state.session.session_id)}` : '';
        const url = withToken(`/api/report?fmt=${fmt}${sid}&download=${fmt === 'html' ? '0' : '1'}`);
        if (fmt === 'html') window.open(url, '_blank', 'noopener');
        else { const a = document.createElement('a'); a.href = url; a.download = ''; a.click(); }
      });
    });

    $('sessions-list').addEventListener('click', (e) => {
      const item = e.target.closest('[data-sid]');
      if (item) window.open(withToken(`/api/report?fmt=html&session_id=${encodeURIComponent(item.dataset.sid)}`), '_blank', 'noopener');
    });

    $('btn-clients-view').addEventListener('click', () => openClientsDrawer(null));
    $('btn-clear-events').addEventListener('click', () => {
      state.localEvents = [];
      $('event-log').innerHTML = '<div class="muted small pad">View cleared (session log on disk is untouched).</div>';
      $('event-count').textContent = '0';
    });
    $('drawer-close').addEventListener('click', () => $('drawer-overlay').classList.add('hidden'));
    $('drawer-overlay').addEventListener('click', (e) => {
      if (e.target === $('drawer-overlay')) $('drawer-overlay').classList.add('hidden');
      const tc = e.target.closest('[data-target-client]');
      if (tc) {
        $('audit-client').value = tc.dataset.targetClient;
        state.allowBssids.add(tc.dataset.clientAp);
        $('drawer-overlay').classList.add('hidden');
        renderAps(); renderScope(); renderKpis();
        showBanner(`Targeting client ${tc.dataset.targetClient} on ${tc.dataset.clientAp}`, false);
      }
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') $('drawer-overlay').classList.add('hidden');
    });
  }

  async function bootData() {
    await Promise.all([loadConfig(), loadInterfaces()]);
    const [snap, sess] = await Promise.all([api('/api/snapshot'), api('/api/session')]);
    applySnapshot(snap);
    applyStatus({ session: sess, scan_running: false, ambient_live: false });
    await loadSessions();
  }

  async function boot() {
    bindEvents();
    const params = new URLSearchParams(location.search);
    state.token = params.get('token') || sessionStorage.getItem('jamfi_token') || '';
    const health = await fetch('/api/health').then(r => r.json());
    state.mock = Boolean(health.mock);
    $('version').textContent = health.version || '2.0';
    $('mode-pill').textContent = state.mock ? 'SIMULATION' : 'LIVE RADIO';
    $('mode-pill').className = `pill ${state.mock ? 'sim' : 'live'}`;
    $('ambient-wrap').classList.toggle('hidden', !state.mock);
    if (!state.mock) {
      document.querySelector('#audit-backend option[value="mock"]').remove();
    }
    if (health.auth_required) {
      if (!state.token) { showAuth(); return; }
      try { await api('/api/snapshot'); } catch (_) { return; }
    }
    $('auth-overlay').classList.add('hidden');
    await bootData();
    connectWs();
  }

  boot().catch((err) => showBanner(`Failed to initialize dashboard: ${err.message}`));
})();
