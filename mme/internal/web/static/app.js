'use strict';
// Hyperion MME management UI. Plain ES2020, no build step, no third-party code.

const MARK = '<svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="7" fill="currentColor"/><ellipse cx="16" cy="16" rx="14" ry="5" fill="none" stroke="currentColor" stroke-width="2.2" opacity=".8" transform="rotate(-20 16 16)"/></svg>';
const PAGES = [
  ['dashboard', 'Dashboard'], ['enbs', 'eNodeBs'], ['ues', 'UEs'],
  ['alerts', 'Public alerts'], ['config', 'Configuration'], ['logs', 'Logs'], ['system', 'System'],
];

const state = { user: null, timer: null, badgeTimer: null, logSource: null, status: null };

// ---------- DOM helpers ----------
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else if (k === 'value') e.value = v;
    else if (k === 'checked') e.checked = !!v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    e.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return e;
}
function icon(markup) {
  const t = document.createElement('template');
  t.innerHTML = markup; // static, trusted markup only
  return t.content.firstChild;
}
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
// put appends children, flattening arrays and skipping null/false (DOM append does neither).
function put(parent, ...kids) {
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    parent.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return parent;
}
function none(text) { return el('span', { class: 'na' }, text || 'none'); }
function pill(text, kind) { return el('span', { class: 'pill ' + (kind || 'mute') }, text); }
function ago(ts) {
  if (!ts || ts.startsWith('0001')) return 'never';
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
  if (s < 60) return Math.floor(s) + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
}
function dur(ts) {
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return (d ? d + 'd ' : '') + (h ? h + 'h ' : '') + m + 'm';
}
function toast(msg, bad) {
  const t = el('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), bad ? 6000 : 3000);
}
function table(cols, rows, onRow) {
  if (!rows.length) return el('div', { class: 'empty' }, 'Nothing to show yet.');
  return el('div', { class: 'table-wrap' }, el('table', {},
    el('thead', {}, el('tr', {}, cols.map(c => el('th', {}, c[0])))),
    el('tbody', {}, rows.map(r => el('tr', { style: onRow ? 'cursor:pointer' : null, onclick: onRow ? () => onRow(r) : null },
      cols.map(c => el('td', {}, c[1](r))))))));
}
function modal(title, body, buttons) {
  const back = el('div', { class: 'modal-back' });
  const close = () => back.remove();
  back.addEventListener('click', e => { if (e.target === back) close(); });
  back.append(el('div', { class: 'modal' }, el('h3', {}, title), body,
    el('div', { class: 'actions', style: 'margin-top:16px;justify-content:flex-end' },
      (buttons || []).map(([label, fn, cls]) => el('button', { class: cls || '', onclick: () => fn(close) }, label)),
      el('button', { onclick: close }, 'Close'))));
  document.body.append(back);
  return close;
}
function sparkline(values, color) {
  const w = 160, h = 34;
  const ns = 'http://www.w3.org/2000/svg';
  const s = document.createElementNS(ns, 'svg');
  s.setAttribute('viewBox', `0 0 ${w} ${h}`);
  s.setAttribute('preserveAspectRatio', 'none');
  if (values.length < 2) return s;
  const max = Math.max(1, ...values), step = w / (values.length - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(h - 2 - (v / max) * (h - 6)).toFixed(1)}`).join(' ');
  const area = document.createElementNS(ns, 'polygon');
  area.setAttribute('points', `0,${h} ${pts} ${w},${h}`);
  area.setAttribute('fill', color);
  area.setAttribute('opacity', '0.12');
  const line = document.createElementNS(ns, 'polyline');
  line.setAttribute('points', pts);
  line.setAttribute('fill', 'none');
  line.setAttribute('stroke', color);
  line.setAttribute('stroke-width', '2');
  line.setAttribute('vector-effect', 'non-scaling-stroke');
  s.append(area, line);
  return s;
}

// ---------- API ----------
async function api(method, path, body) {
  const opts = { method, headers: { 'X-Hyperion-CSRF': '1' }, credentials: 'same-origin' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  if (r.status === 401 && path !== '/api/login') {
    showLogin();
    throw new Error('Please sign in.');
  }
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json() : await r.text();
  if (!r.ok) {
    if (r.status === 403 && data && data.must_change) showSetPassword();
    throw new Error((data && data.error) || r.statusText);
  }
  return data;
}

// ---------- login & shell ----------
function brand(link) {
  return el(link ? 'a' : 'div', { class: 'brand', href: link ? '#/dashboard' : null, 'aria-label': 'Hyperion MME' }, icon(MARK),
    el('span', { class: 'word' }, 'HYPERION', el('span', {}, 'MME')));
}

function showLogin() {
  stopTimers();
  if (state.badgeTimer) clearInterval(state.badgeTimer);
  state.badgeTimer = null;
  state.user = null;
  const err = el('div', { class: 'err' });
  const user = el('input', { autocomplete: 'username', value: 'admin' });
  const pass = el('input', { type: 'password', autocomplete: 'current-password' });
  const form = el('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      try {
        const r = await api('POST', '/api/login', { username: user.value, password: pass.value });
        state.user = r.user;
        if (r.must_change) showSetPassword(pass.value); else renderShell();
      } catch (x) { err.textContent = x.message; }
    }
  },
    el('label', { class: 'f' }, el('span', {}, 'Username'), user),
    el('label', { class: 'f' }, el('span', {}, 'Password'), pass),
    err, el('button', { class: 'go', type: 'submit' }, 'Sign in'));
  const hint = el('p', { class: 'hint' });
  api('GET', '/api/login-info').then(i => put(clear(hint), i.default_password
    ? ['First sign in: user ', el('b', {}, 'admin'), ', password ', el('b', {}, 'admin'), '. You then choose your own password.']
    : 'Forgotten the password? Remove the file admin-password from the MME state directory and restart the MME.')).catch(() => {});
  put(clear(document.getElementById('root')), el('div', { class: 'login' },
    el('div', { class: 'band', 'aria-hidden': 'true' }, el('i'), el('i')),
    el('div', { class: 'card' }, brand(false), el('p', { class: 'tagline' }, 'Mobility Management Entity'), form, hint)));
  setTimeout(() => pass.focus(), 50);
}

// showSetPassword asks for a new password after signing in with the default
// one; the MME allows nothing else until it is set.
function showSetPassword(current) {
  stopTimers();
  if (state.badgeTimer) clearInterval(state.badgeTimer);
  state.badgeTimer = null;
  const err = el('div', { class: 'err' });
  const pw1 = el('input', { type: 'password', autocomplete: 'new-password' });
  const pw2 = el('input', { type: 'password', autocomplete: 'new-password' });
  const form = el('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      if (pw1.value.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
      if (pw1.value !== pw2.value) { err.textContent = 'The two passwords are different.'; return; }
      try {
        await api('POST', '/api/system/password', { current: current || '', new: pw1.value });
        toast('Password saved');
        renderShell();
      } catch (x) { err.textContent = x.message; }
    }
  },
    el('label', { class: 'f' }, el('span', {}, 'New password'), pw1, el('small', {}, 'At least 8 characters, and not admin.')),
    el('label', { class: 'f' }, el('span', {}, 'Type it again'), pw2),
    err, el('button', { class: 'go', type: 'submit' }, 'Save password'));
  put(clear(document.getElementById('root')), el('div', { class: 'login' },
    el('div', { class: 'band', 'aria-hidden': 'true' }, el('i'), el('i')),
    el('div', { class: 'card' }, brand(false), el('p', { class: 'tagline' }, 'Choose your password'),
      el('p', { class: 'hint first' }, 'You signed in with the default password. Choose your own to carry on. It replaces admin for everyone who signs in to this MME.'),
      form)));
  setTimeout(() => pw1.focus(), 50);
}

function renderShell() {
  const nav = el('nav', { class: 'primary-nav', 'aria-label': 'Primary navigation' },
    PAGES.map(([id, label]) => el('a', { href: '#/' + id, 'data-page': id }, label)));
  const signOut = el('button', { class: 'nav-account', onclick: async () => { await api('POST', '/api/logout'); showLogin(); } }, 'Sign out');
  put(clear(document.getElementById('root')), el('div', { class: 'app' },
    el('header', { class: 'site-header' }, el('div', { class: 'shell header-row' }, brand(true), nav,
      el('div', { class: 'account' }, el('span', {}, 'Signed in as ', el('b', {}, state.user || '')), signOut))),
    el('div', { class: 'status-bar' }, el('div', { class: 'shell' }, el('span', { id: 'node-name' }), el('span', { id: 'node-ver' }))),
    el('div', { class: 'page' }, el('div', { class: 'band', 'aria-hidden': 'true' }, el('i'), el('i')), el('main', { id: 'main', class: 'shell' })),
    el('footer', { class: 'site-footer' }, el('div', { class: 'shell footer-row' },
      el('div', {}, el('strong', {}, 'Hyperion MME'), 'LTE Mobility Management Entity'),
      el('a', { href: 'https://lodestarnetworks.co.uk/', target: '_blank', rel: 'noopener' }, 'Lodestar Networks')))));
  api('GET', '/api/status').then(setNode).catch(() => {});
  const badge = () => api('GET', '/api/problems?summary=1').then(updateBadge).catch(() => {});
  if (state.badgeTimer) clearInterval(state.badgeTimer);
  state.badgeTimer = setInterval(badge, 30000);
  badge();
  route();
}

function setNode(st) {
  const n = document.getElementById('node-name'), v = document.getElementById('node-ver');
  if (n) put(clear(n), 'MME ', el('b', {}, st.name || ''), ' on ', el('b', {}, st.hostname || ''));
  if (v) put(clear(v), 'Version ', el('b', {}, st.version || ''));
}

function stopTimers() {
  if (state.timer) clearInterval(state.timer);
  state.timer = null;
  if (state.logSource) state.logSource.close();
  state.logSource = null;
}

async function route() {
  if (!state.user) return;
  stopTimers();
  document.querySelectorAll('.modal-back').forEach(m => m.remove());
  const [, page, arg] = (location.hash || '#/dashboard').split('/');
  const id = PAGES.some(p => p[0] === page) ? page : 'dashboard';
  document.querySelectorAll('.primary-nav a').forEach(a => a.classList.toggle('active', a.dataset.page === id));
  const main = document.getElementById('main');
  clear(main);
  try {
    await VIEWS[id](main, arg);
  } catch (e) {
    put(main, el('div', { class: 'card' }, 'Error: ' + e.message));
  }
}
window.addEventListener('hashchange', route);

function header(title, sub, ...right) {
  return el('div', { class: 'top' }, el('div', {}, el('h1', {}, title), sub ? el('p', { class: 'lede' }, sub) : null),
    el('div', { class: 'actions' }, right));
}

function restartBanner(st) {
  if (!st || !st.restart_required) return null;
  return el('div', { class: 'banner' }, el('div', {}, el('b', {}, 'Configuration saved. '), 'Restart the MME to apply it.'),
    el('button', { class: 'primary', onclick: restartNow }, 'Restart now'));
}

function problemBanner(pr) {
  if (!pr || !pr.errors_last_hour) return null;
  const top = (pr.problems || [])[0];
  return el('div', { class: 'banner bad' },
    el('div', {}, el('b', {}, plural(pr.errors_last_hour, 'error') + ' in the last hour. '), top ? 'Latest: ' + top.msg + '.' : ''),
    el('a', { class: 'btn', href: '#/logs' }, 'Open Logs'));
}

async function restartNow() {
  if (!confirm('Restart the MME now? Attached UEs will need to re-attach.')) return;
  await api('POST', '/api/system/restart');
  toast('Restarting. The page will reconnect.');
  setTimeout(() => location.reload(), 5000);
}

// ---------- views ----------
const VIEWS = {};

VIEWS.dashboard = async (main) => {
  const body = el('div');
  put(main, body);
  const draw = async () => {
    const [st, ts, pr] = await Promise.all([api('GET', '/api/status'), api('GET', '/api/timeseries'),
      api('GET', '/api/problems?summary=1').catch(() => null)]);
    updateBadge(pr);
    state.status = st;
    setNode(st);
    const s = st.stats, r = st.resolved;
    const series = k => ts.map(x => x[k]);
    const kpi = (label, v, values, color) => el('div', { class: 'card kpi' }, el('div', { class: 'v' }, v), el('div', { class: 'l' }, label),
      values ? sparkline(values, color) : null);
    const ready = st.ready ? pill('Ready', 'ok') : pill('Not ready: ' + st.ready_reason, 'bad');
    const procs = st.procedures || {};
    const procRows = ['attach', 'tau', 'service-request', 'detach', 'network-detach', 'x2-handover', 's1-handover', 'paging', 'dedicated-bearer', 'pdn-connectivity']
      .map(p => ({ p, ok: procs[p + '/success'] || 0, bad: (procs[p + '/failure'] || 0) + (procs[p + '/reject'] || 0) }))
      .filter(x => x.ok || x.bad || ['attach', 'tau', 'service-request'].includes(x.p));
    put(clear(body), 
      header('Dashboard', `${st.name} on ${st.hostname}`, ready),
      restartBanner(st),
      problemBanner(pr),
      el('div', { class: 'grid kpis' },
        kpi('Connected eNodeBs', s.enbs, series('enbs'), '#087eaa'),
        kpi('Registered UEs', s.registered, series('connected').map((v, i) => v + ts[i].idle), '#5d9b2f'),
        kpi('ECM-CONNECTED', s.connected, series('connected'), '#0aa0c4'),
        kpi('ECM-IDLE', s.idle, series('idle'), '#527580'),
        kpi('PDN sessions', s.pdns, series('pdns'), '#07546e'),
        kpi('EPS bearers', s.bearers, series('bearers'), '#40c1d7')),
      el('div', { class: 'grid two', style: 'margin-top:16px' },
        el('div', { class: 'card' }, el('h2', {}, 'MME identity'), el('div', { class: 'kv' },
          el('div', {}, 'MME IP (auto)'), el('div', {}, el('b', { class: 'mono' }, r.detection.ip), ' ', pill(r.detection.method + (r.detection.interface ? ' on ' + r.detection.interface : ''), 'mute')),
          el('div', {}, 'S1-MME (SCTP)'), el('div', { class: 'mono' }, (r.s1_ips || []).join(', ') + ':' + st.s1_port),
          el('div', {}, 'S11 (GTPv2-C)'), el('div', { class: 'mono' }, r.s11_ip + ':' + st.s11_port),
          el('div', {}, 'GUMMEI'), el('div', { class: 'mono' }, `MMEGI ${st.mmegi}, MMEC ${st.mmec}`),
          el('div', {}, 'Operators'), el('div', {}, (st.operators || []).join(', ')),
          el('div', {}, 'Diameter identity'), el('div', { class: 'mono' }, r.origin_host),
          el('div', {}, 'Relative capacity'), el('div', {}, String(st.relative_capacity)),
          el('div', {}, 'GTP restart counter'), el('div', {}, String(s.gtp_restart_counter)),
          el('div', {}, 'Uptime'), el('div', {}, dur(s.started_at)),
          el('div', {}, 'Version'), el('div', {}, st.version + (st.commit ? ' (' + st.commit + ')' : '')))),
        el('div', { class: 'card' }, el('h2', {}, 'Procedures'), table([
          ['Procedure', x => x.p], ['Success', x => String(x.ok)], ['Failed / rejected', x => x.bad ? pill(String(x.bad), 'bad') : '0'],
        ], procRows))),
      el('div', { class: 'grid two', style: 'margin-top:16px' },
        el('div', { class: 'card' }, el('h2', {}, 'Gateways (SGW-C / PGW-C)'), table([
          ['Name', g => el('b', {}, g.name)], ['Role', g => g.role.toUpperCase() + (g.backup ? ' (backup)' : '')],
          ['Address', g => el('span', { class: 'mono' }, g.address)],
          ['Path', g => g.role === 'pgw' ? pill('via SGW', 'mute') : (g.up ? pill('up', 'ok') : pill('down', 'bad'))],
          ['Sessions', g => String(g.sessions || 0)], ['Restarts', g => String(g.restarts || 0)],
        ], st.gateways || [])),
        el('div', { class: 'card' }, el('h2', {}, 'HSS / Diameter peers'), table([
          ['Peer', p => el('b', {}, p.name)], ['Address', p => el('span', { class: 'mono' }, p.address)],
          ['Realm', p => p.realm || 'default'], ['State', p => p.state === 'open' ? pill('open', 'ok') : pill(p.state, 'bad')],
          ['Host', p => p.peer_host || none()], ['Req / fail', p => `${p.requests} / ${p.failures}`],
        ], st.diameter || []))),
      (st.pool || []).length || (st.vlrs || []).length ? el('div', { class: 'grid two', style: 'margin-top:16px' },
        el('div', { class: 'card' }, el('h2', {}, 'MME pool & 5G core (S10 / N26)'), (st.pool || []).length ? table([
          ['Peer', p => el('b', {}, p.name)], ['Kind', p => p.kind === 'amf' ? pill('AMF over N26', 'mute') : pill('MME over S10', 'mute')],
          ['Address', p => el('span', { class: 'mono' }, p.address)],
          ['Path', p => p.up ? pill('up', 'ok') : (p.seen ? pill('down', 'bad') : pill('not yet seen', 'warn'))],
        ], st.pool) : el('div', { class: 'empty' }, 'No pool peers configured.')),
        el('div', { class: 'card' }, el('h2', {}, 'MSC / VLR (SGs)'), (st.vlrs || []).length ? table([
          ['VLR', v => el('b', {}, v.name)], ['Address', v => el('span', { class: 'mono' }, v.address)], ['LAI', v => v.lai],
          ['Association', v => v.up ? pill('up', 'ok') : pill('down', 'bad')], ['Tx / rx', v => `${v.tx} / ${v.rx}`],
        ], st.vlrs) : el('div', { class: 'empty' }, 'SGs is not enabled.'))) : null,
      el('div', { class: 'card', style: 'margin-top:16px' }, el('h2', {}, 'Recent events'), table([
        ['Time', e => new Date(e.time).toLocaleTimeString()], ['Event', e => e.kind],
        ['Result', e => pill(e.result, e.result === 'success' ? 'ok' : (e.result === 'attempt' ? 'mute' : (e.result === 'warning' || e.result === 'aborted' || e.result === 'cancelled' ? 'warn' : 'bad')))],
        ['IMSI', e => e.imsi ? el('a', { href: '#/ues/' + e.imsi, class: 'mono' }, e.imsi) : none()], ['Detail', e => e.detail || ''],
      ], (st.events || []).slice().reverse())));
  };
  await draw();
  state.timer = setInterval(() => draw().catch(() => {}), 5000);
};

VIEWS.enbs = async (main) => {
  const body = el('div');
  put(main, header('eNodeBs', 'S1-MME associations with completed S1 setup'), body);
  const draw = async () => {
    const list = await api('GET', '/api/enbs');
    put(clear(body), el('div', { class: 'card' }, table([
      ['Name', e => e.name ? el('b', {}, e.name) : none('unnamed')], ['Global eNB ID', e => el('span', { class: 'mono' }, e.id)],
      ['Address', e => el('span', { class: 'mono' }, e.address)], ['Tracking areas', e => (e.tas || []).join(', ')],
      ['UEs', e => String(e.ues)], ['Streams', e => String(e.streams)], ['Connected', e => dur(e.connected_at)],
    ], list)));
  };
  await draw();
  state.timer = setInterval(() => draw().catch(() => {}), 5000);
};

function ueState(u) {
  if (u.emm !== 'REGISTERED') return pill('deregistered', 'mute');
  return u.ecm === 'CONNECTED' ? pill('connected', 'ok') : pill(u.paging ? 'idle, paging' : 'idle', u.paging ? 'warn' : 'mute');
}

VIEWS.ues = async (main, arg) => {
  const q = el('input', { class: 'search', placeholder: 'Search IMSI, MSISDN, IP or GUTI' });
  const body = el('div');
  put(main, header('UEs', 'UE contexts held by this MME', q), body);
  const draw = async () => {
    const list = await api('GET', '/api/ues' + (q.value ? '?q=' + encodeURIComponent(q.value) : ''));
    put(clear(body), el('div', { class: 'card' }, table([
      ['IMSI', u => el('b', { class: 'mono' }, u.imsi)], ['MSISDN', u => u.msisdn || none()], ['State', ueState],
      ['Operator', u => u.operator || none()], ['eNB', u => u.enb || none()], ['TAI', u => u.tai ? el('span', { class: 'mono' }, u.tai) : none()],
      ['PDN / IP', u => (u.pdns || []).map(p => el('div', {}, p.apn + ' ', el('span', { class: 'mono' }, p.ipv4 || p.ipv6 || '')))],
      ['Bearers', u => String((u.pdns || []).reduce((n, p) => n + (p.bearers || []).length, 0))],
      ['Last seen', u => ago(u.last_seen)],
    ], list, u => { location.hash = '#/ues/' + u.imsi; })));
  };
  q.addEventListener('input', () => draw().catch(() => {}));
  await draw();
  state.timer = setInterval(() => draw().catch(() => {}), 5000);
  if (arg) showUE(arg);
};

async function showUE(imsi) {
  let u;
  try { u = await api('GET', '/api/ues/' + imsi); } catch (e) { toast(e.message, true); return; }
  const act = (action, label, warn) => [label, async (close) => {
    if (warn && !confirm(warn)) return;
    try { await api('POST', `/api/ues/${imsi}/${action}`); toast(label + ': done'); close(); } catch (e) { toast(e.message, true); }
  }, action.startsWith('detach') || action === 'purge' ? 'danger' : ''];
  const pdns = (u.pdns || []).map(p => el('div', { class: 'rowcard' },
    el('div', { class: 'rowhead' }, el('span', {}, `${p.apn} (${p.type})`), pill('EBI ' + p.ebi, 'mute')),
    el('div', { class: 'kv', style: 'margin-bottom:10px' },
      el('div', {}, 'IPv4 / IPv6'), el('div', { class: 'mono' }, (p.ipv4 || 'none') + ' / ' + (p.ipv6 || 'none')),
      el('div', {}, 'APN-AMBR'), el('div', {}, `${p.ambr_dl_kbps} kbps down / ${p.ambr_ul_kbps} kbps up`),
      el('div', {}, 'SGW / PGW'), el('div', { class: 'mono' }, (p.sgw || 'none') + ' / ' + (p.pgw || 'none'))),
    table([['EBI', b => String(b.ebi)], ['QCI', b => String(b.qci)], ['GBR', b => b.gbr_dl_kbps ? `${b.gbr_dl_kbps}/${b.gbr_ul_kbps} kbps` : none()],
      ['SGW TEID', b => el('span', { class: 'mono' }, '0x' + b.sgw_teid.toString(16))],
      ['eNB TEID', b => b.enb_teid ? el('span', { class: 'mono' }, '0x' + b.enb_teid.toString(16)) : none()]], p.bearers || [])));
  modal('UE ' + imsi, el('div', {},
    el('div', { class: 'kv', style: 'margin-bottom:14px' },
      el('div', {}, 'State'), el('div', {}, ueState(u), u.procedure ? ' ' + u.procedure : ''),
      el('div', {}, 'MSISDN'), el('div', {}, u.msisdn || none()),
      el('div', {}, 'IMEISV'), el('div', { class: 'mono' }, u.imeisv || none()),
      el('div', {}, 'GUTI'), el('div', { class: 'mono' }, u.guti || none()),
      el('div', {}, 'Operator'), el('div', {}, u.operator || none()),
      el('div', {}, 'eNB'), el('div', {}, u.enb ? `${u.enb} (eNB-UE ${u.enb_ue_id}, MME-UE ${u.mme_ue_id})` : none()),
      el('div', {}, 'TAI / ECGI'), el('div', { class: 'mono' }, (u.tai || 'none') + ' / ' + (u.ecgi || 'none')),
      el('div', {}, 'NAS security'), el('div', {}, u.security || none()),
      el('div', {}, 'Capabilities'), el('div', {}, (u.features || []).length ? (u.features || []).map(f => pill(f, 'mute')) : none()),
      el('div', {}, 'Equipment (EIR)'), el('div', {}, u.equipment ? pill(u.equipment, u.equipment === 'whitelisted' ? 'ok' : (u.equipment === 'greylisted' ? 'warn' : 'bad')) : none()),
      u.handed_over_to ? el('div', {}, 'Handed over to') : null, u.handed_over_to ? el('div', {}, u.handed_over_to) : null,
      el('div', {}, 'Attached'), el('div', {}, ago(u.attached_at))),
    pdns.length ? pdns : el('div', { class: 'empty' }, 'No PDN connections.')),
    [act('page', 'Page'), act('release', 'Release S1'), act('detach-reattach', 'Detach (re-attach)', 'Detach this UE and ask it to re-attach?'),
      act('detach', 'Detach', 'Detach this UE?'), act('purge', 'Purge context', 'Delete all sessions and forget this UE?')]);
}

VIEWS.alerts = async (main) => {
  const body = el('div');
  put(main, header('Public alerts', 'Emergency alerts broadcast to every handset in the chosen area (EU-Alert / CMAS, ETWS)'), body);
  const draw = async () => {
    const w = await api('GET', '/api/warnings');
    const cat = el('select', {}, w.categories.map(c => el('option', { value: c }, c)));
    cat.value = 'test';
    const text = el('textarea', { rows: 4, placeholder: 'Message shown on handsets', style: 'width:100%' });
    const count = el('small', {}, '0 characters');
    text.addEventListener('input', () => { count.textContent = text.value.length + ' characters (93 per page in GSM 7-bit, up to 15 pages)'; });
    const tacs = el('input', { placeholder: 'Empty = every tracking area, for example 1-20, 34' });
    const rep = el('input', { type: 'number', value: '60' });
    const nb = el('input', { type: 'number', value: '0' });
    const send = async () => {
      if (!text.value.trim()) { toast('Enter the alert text', true); return; }
      if (!confirm(`Broadcast this ${cat.value} alert to handsets now?`)) return;
      try {
        const r = await api('POST', '/api/warnings', { category: cat.value, text: text.value,
          tacs: tacs.value.split(',').map(s => s.trim()).filter(Boolean), repetition_sec: +rep.value, broadcasts: +nb.value });
        toast(`Alert sent to ${r.enbs} eNodeB(s)`);
        draw();
      } catch (e) { toast(e.message, true); }
    };
    put(clear(body),
      el('div', { class: 'card' }, el('h2', {}, 'Send an alert'),
        el('div', { class: 'fields' },
          el('label', { class: 'f' }, el('span', {}, 'Category'), cat, el('small', {}, 'presidential/extreme/severe = EU-Alert levels; test and exercise for drills')),
          el('label', { class: 'f' }, el('span', {}, 'Tracking areas'), tacs),
          el('label', { class: 'f' }, el('span', {}, 'Repeat every (s)'), rep),
          el('label', { class: 'f' }, el('span', {}, 'Number of broadcasts'), nb, el('small', {}, '0 = repeat until stopped'))),
        el('label', { class: 'f' }, el('span', {}, 'Message'), text, count),
        el('button', { class: 'primary', onclick: send }, 'Broadcast alert')),
      el('div', { class: 'card', style: 'margin-top:16px' }, el('h2', {}, 'Active alerts'), w.active.length ? table([
        ['Started', a => new Date(a.started).toLocaleString()], ['Category', a => a.category || String(a.message_id)],
        ['Text', a => a.text || '(from CBC)'], ['Area', a => (a.tais || []).join(', ') || 'all'], ['Source', a => a.source],
        ['eNodeBs', a => `${a.confirmed}/${a.enbs}`],
        ['', a => el('button', { class: 'small danger', onclick: async () => {
          try { await api('DELETE', `/api/warnings/${a.message_id}/${a.serial_number}`); toast('Alert stopped'); draw(); } catch (e) { toast(e.message, true); }
        } }, 'Stop')],
      ], w.active) : el('div', { class: 'empty' }, 'No alert is being broadcast.')));
  };
  await draw();
};

// ---------- configuration ----------
const SCHEMA = [
  { id: 'identity', title: 'MME identity', fields: [
    ['mme.name', 'MME name', 'text', 'Advertised to eNodeBs in S1 SETUP RESPONSE and used for the Diameter identity.'],
    ['mme.group_id', 'MME group ID (MMEGI)', 'int', 'Same for every MME in a pool (0-65535).'],
    ['mme.code', 'MME code (MMEC)', 'int', 'Unique per MME within the pool (0-255).'],
    ['mme.relative_capacity', 'Relative MME capacity', 'int', 'Load-balancing weight for eNodeBs; 0 drains this MME.'],
    ['mme.max_ues', 'Maximum UE contexts', 'int', 'Overload control starts at 95% of this value.'],
    ['mme.max_attach_rate', 'Attach rate limit (per second)', 'int', '0 = unlimited. Excess attaches get congestion (#22) with a back-off timer, protecting the HSS during mass re-attach.'],
    ['mme.drain_seconds', 'Drain time on shutdown (s)', 'int', 'Capacity 0 is advertised for this long before stopping.'],
  ] },
  { id: 'network', title: 'Network', fields: [
    ['network.s1_addresses', 'S1-MME addresses', 'list', '"auto" = the IP of this machine. Several addresses enable SCTP multi-homing.'],
    ['network.s1_port', 'S1-MME SCTP port', 'int', 'Standard: 36412.'],
    ['network.s11_address', 'S11 address', 'text', '"auto" or an IP of this machine.'],
    ['network.s11_port', 'S11 GTP-C port', 'int', 'Standard: 2123.'],
    ['network.interface', 'Auto-detect on interface', 'iface', 'Empty = use the default route. Set to pin "auto" to an interface.'],
    ['network.sctp_streams', 'SCTP streams', 'int', ''],
    ['network.sctp_rto_initial_ms', 'SCTP RTO initial (ms)', 'int', ''],
    ['network.sctp_rto_min_ms', 'SCTP RTO min (ms)', 'int', ''],
    ['network.sctp_rto_max_ms', 'SCTP RTO max (ms)', 'int', ''],
  ] },
  { id: 'operators', title: 'Operators (PLMNs)', array: 'operators', label: o => `${o.name || 'Operator'} (${o.mcc || 'MCC'}-${o.mnc || 'MNC'})`,
    template: { name: 'New member', mcc: '001', mnc: '01', tacs: ['1'], network_full_name: '', network_short_name: '', ims_voice_over_ps: true, dns: [], pcscf: [], emergency: { enabled: false } },
    intro: 'Each Community Networks Federation member keeps its own PLMN identity, HSS realm, branding and gateways on this shared MME.',
    fields: [
      ['name', 'Name', 'text'], ['mcc', 'MCC', 'text'], ['mnc', 'MNC', 'text', '2 or 3 digits'],
      ['tacs', 'Tracking area codes', 'list', 'for example 1-100, 250'],
      ['network_full_name', 'Network full name', 'text', 'Sent to phones that connect through this PLMN. A name stored on the SIM usually takes priority on the phone.'], ['network_short_name', 'Network short name', 'text', 'Shown where space is short'],
      ['hss_realm', 'HSS realm', 'text', 'Empty = epc.mncXXX.mccYYY.3gppnetwork.org'], ['hss_host', 'HSS host', 'text', 'Optional Destination-Host'],
      ['imsi_prefixes', 'IMSI prefixes', 'list', 'SIMs that belong to this operator. Empty means MCC and MNC.'], ['equivalent_plmns', 'Equivalent PLMNs', 'list', 'Federation partners, for example 234-15'],
      ['ims_voice_over_ps', 'IMS voice over PS (VoLTE)', 'bool'], ['dns', 'DNS (PCO fallback)', 'list'], ['pcscf', 'P-CSCF (PCO fallback)', 'list'],
      ['ue_ambr_cap_dl', 'UE-AMBR cap down (bit/s)', 'int', '0 = no cap'], ['ue_ambr_cap_ul', 'UE-AMBR cap up (bit/s)', 'int', '0 = no cap'],
      ['emergency.enabled', 'Emergency bearer services', 'bool'], ['emergency.apn', 'Emergency APN', 'text'], ['emergency.pgw', 'Emergency PGW', 'text'],
      ['emergency_numbers', 'Emergency numbers', 'emerg', 'number:categories, for example 999:31, 112:31'],
    ] },
  { id: 'hss', title: 'HSS / Diameter', fields: [
    ['diameter.origin_host', 'Origin-Host', 'text', '"auto" = <mme-name>.<realm of the first operator>'],
    ['diameter.origin_realm', 'Origin-Realm', 'text', '"auto" = realm of the first operator'],
    ['diameter.watchdog_sec', 'Watchdog interval (s)', 'int', 'Tw for DWR/DWA'],
    ['diameter.request_timeout_ms', 'Request timeout (ms)', 'int', ''],
  ], arrays: [{ path: 'diameter.peers', title: 'Peers (HSS or DRA)', label: p => `${p.name}, ${p.address}`,
    template: { name: 'hss', address: '127.0.0.1:3868', transport: 'tcp', realm: '', host: '' },
    fields: [['name', 'Name', 'text'], ['address', 'Address (host:port)', 'text'], ['transport', 'Transport', 'select', '', ['tcp', 'sctp']],
      ['realm', 'Realm served', 'text', 'Empty = default route (for example a DRA)'], ['host', 'Expected Origin-Host', 'text']] }] },
  { id: 'gateways', title: 'Gateways', fields: [
    ['gateways.echo_interval_sec', 'GTP echo interval (s)', 'int', 'Path supervision towards SGW-Cs'],
    ['gateways.t3_ms', 'T3-RESPONSE (ms)', 'int', ''], ['gateways.n3', 'N3-REQUESTS', 'int', ''],
    ['gateways.use_subscribed_pgw', 'Prefer PGW from subscription', 'bool', 'MIP6-Agent-Info from the HSS'],
    ['gateways.apn_with_operator_id', 'Send APN with operator identifier', 'bool', ''],
    ['gateways.restoration', 'Restoration on gateway failure', 'select', 'reattach: detach affected UEs with re-attach required so they come back via a healthy gateway', ['reattach', 'local']],
  ], arrays: [
    { path: 'gateways.sgw', title: 'SGW-C (S11)', label: g => `${g.name}, ${g.address}${g.backup ? ', backup' : ''}`,
      template: { name: 'sgw', address: '', priority: 0, weight: 100, tacs: [], operators: [], backup: false },
      fields: [['name', 'Name', 'text'], ['address', 'Address', 'text'], ['priority', 'Priority (lower first)', 'int'], ['weight', 'Weight', 'int'],
        ['tacs', 'Serves TACs', 'list', 'Empty = all'], ['operators', 'Operators', 'list', 'Names or PLMNs; empty = all'], ['backup', 'Backup only', 'bool', 'Used when no primary is healthy']] },
    { path: 'gateways.pgw', title: 'PGW-C (S5/S8)', label: g => `${g.name}, ${g.address}${g.backup ? ', backup' : ''}`,
      template: { name: 'pgw', address: '', priority: 0, weight: 100, apns: [], tacs: [], operators: [], backup: false },
      fields: [['name', 'Name', 'text'], ['address', 'Address', 'text'], ['priority', 'Priority (lower first)', 'int'], ['weight', 'Weight', 'int'],
        ['apns', 'APNs', 'list', 'Empty = all'], ['tacs', 'Serves TACs (local breakout)', 'list', 'Empty = all'],
        ['operators', 'Operators', 'list', 'Empty = all'], ['backup', 'Backup only', 'bool']] }] },
  { id: 'nas', title: 'NAS & security', fields: [
    ['nas.integrity', 'Integrity algorithms (preference)', 'list', 'EIA2, EIA1, EIA3'],
    ['nas.ciphering', 'Ciphering algorithms (preference)', 'list', 'EEA2, EEA1, EEA3, EEA0'],
    ['nas.t3412_min', 'Periodic TAU T3412 (min)', 'int'], ['nas.t3402_min', 'T3402 (min)', 'int'],
    ['nas.t3450_sec', 'T3450 (s)', 'int'], ['nas.t3460_sec', 'T3460 (s)', 'int'], ['nas.t3470_sec', 'T3470 (s)', 'int'],
    ['nas.t3422_sec', 'T3422 (s)', 'int'], ['nas.t3485_sec', 'T3485 (s)', 'int'], ['nas.t3489_sec', 'T3489 (s)', 'int'],
    ['nas.t3413_sec', 'Paging T3413 (s)', 'int'], ['nas.paging_retries', 'Paging retries', 'int'],
    ['nas.implicit_detach_min', 'Implicit detach (min)', 'int'], ['nas.deregistered_retention_min', 'Keep deregistered contexts (min)', 'int'],
    ['nas.always_authenticate', 'Authenticate every attach', 'bool'], ['nas.request_imeisv', 'Request IMEISV', 'bool'],
    ['nas.purge_on_detach', 'Purge UE in HSS on detach', 'bool'], ['nas.emm_information', 'Send EMM INFORMATION', 'bool'],
    ['nas.guti_realloc_on_tau', 'New GUTI on every TAU', 'bool'],
    ['nas.combined_attach_cause', 'Combined attach EMM cause', 'int', '18 = CS domain not available (VoLTE-only network)'],
    ['nas.tai_list_size', 'TAI list size', 'int', '1-16'],
    ['nas.t3346_min', 'Congestion back-off from (min)', 'int', 'T3346 sent with congestion rejects is random in this range'],
    ['nas.t3346_max', 'Congestion back-off to (min)', 'int'],
  ] },
  { id: 'pool', title: 'MME pool & 5G core', fields: [
    ['pool.dns_discovery', 'Find unknown peers in DNS', 'bool', 'mmecXX.mmegiXXXX.mme.epc.mncXXX.mccXXX.3gppnetwork.org and tac-lb/tac-hb names (TS 23.003)'],
    ['pool.transfer_guard_sec', 'Keep handed-over contexts (s)', 'int', 'Until the HSS cancels the old registration'],
    ['pool.n26', 'N26 interworking with a 5G core', 'bool', 'Marks sessions of 5G-capable UEs for interworking; implied by an AMF peer'],
  ], arrays: [{ path: 'pool.peers', title: 'Peers (MMEs over S10, AMFs over N26)', label: p => `${p.name}, ${(p.kind || 'mme').toUpperCase()}, ${p.address}`,
    template: { name: 'mme-2', kind: 'mme', address: '', plmns: [], group_id: 1, codes: [2], tacs: [] },
    fields: [['name', 'Name', 'text'], ['kind', 'Kind', 'select', 'mme = another MME (S10), amf = 5G core AMF (N26)', ['mme', 'amf']],
      ['address', 'GTP-C address', 'text', 'ip or ip:port (2123)'], ['plmns', 'PLMNs', 'list', 'Empty = any'],
      ['group_id', 'MME group ID (MMEGI)', 'int', 'MME peers'], ['codes', 'MME codes (MMEC)', 'intlist', 'MME peers, for example 2, 3'],
      ['amf_region_id', 'AMF region ID', 'int', 'AMF peers'], ['amf_set_id', 'AMF set ID', 'int', 'AMF peers (0-1023)'],
      ['tacs', 'Tracking areas served', 'list', 'Handover targets; 5GS TACs for AMFs (for example 0x0100-0x01ff)']] }] },
  { id: 'sgs', title: 'SGs (CS fallback & SMS)', fields: [
    ['sgs.enabled', 'Enable SGs', 'bool', 'Combined attach, CS fallback and SMS over SGs through an MSC/VLR'],
    ['sgs.mme_name', 'MME name', 'text', 'Empty = mmecXX.mmegiXXXX.mme.epc.mncXXX.mccXXX.3gppnetwork.org'],
    ['sgs.sms_only', 'SMS only (no CS fallback)', 'bool'],
  ], arrays: [{ path: 'sgs.vlrs', title: 'MSC/VLRs', label: v => `${v.name}, ${v.address}, LAI ${v.lai}`,
    template: { name: 'vlr1.example.org', address: '', lai: '001-01-1', tacs: [] },
    fields: [['name', 'VLR name', 'text'], ['address', 'SCTP address', 'text', 'ip or ip:port (29118)'],
      ['lai', 'Location area', 'text', 'MCC-MNC-LAC'], ['tacs', 'Tracking areas', 'list', 'Empty = all']] }] },
  { id: 'eir', title: 'Equipment check (EIR)', fields: [
    ['eir.enabled', 'Check IMEIs at attach (S13)', 'bool', 'Asks the EIR over Diameter'],
    ['eir.realm', 'EIR realm', 'text', 'Empty = the HSS realm of the operator'], ['eir.host', 'EIR host', 'text', 'Optional'],
    ['eir.on_error', 'If the EIR does not answer', 'select', '', ['allow', 'reject']],
    ['eir.reject_greylisted', 'Reject greylisted handsets', 'bool', 'Otherwise they are admitted and flagged'],
  ] },
  { id: 'pws', title: 'Public warning', fields: [
    ['pws.sbc_enabled', 'Accept cell broadcast centres (SBc-AP)', 'bool', 'Alerts can always be sent from the Public alerts page'],
    ['pws.sbc_port', 'SBc-AP SCTP port', 'int', 'Standard: 29168'],
  ] },
  { id: 'ciot', title: 'Cellular IoT', fields: [
    ['ciot.psm', 'Power saving mode', 'bool', 'Accept T3324 / extended T3412 requested by devices'],
    ['ciot.max_active_time_sec', 'Max active time T3324 (s)', 'int', '0 = as requested'],
    ['ciot.max_periodic_tau_min', 'Max extended periodic TAU (min)', 'int', '0 = as requested'],
    ['ciot.edrx', 'Extended DRX', 'bool'],
    ['ciot.control_plane', 'Data over NAS (control plane CIoT)', 'bool', 'Small data via the MME and S11-U (GTP-U 2152)'],
    ['ciot.attach_without_pdn', 'Attach without PDN connection', 'bool'],
  ] },
  { id: 'web', title: 'Web & logging', fields: [
    ['web.listen', 'Web UI listen address', 'text', ':8443'], ['web.tls', 'TLS', 'select', '', ['self-signed', 'files', 'off']],
    ['web.cert_file', 'Certificate file', 'text'], ['web.key_file', 'Key file', 'text'], ['web.admin_user', 'Admin user', 'text'],
    ['web.session_hours', 'Session lifetime (h)', 'int'], ['web.metrics_public', 'Public /metrics', 'bool', 'Allow Prometheus to scrape without login'],
    ['log.level', 'Log level', 'select', '', ['debug', 'info', 'warn', 'error']], ['log.format', 'Log format', 'select', '', ['json', 'text']],
    ['log.buffer_lines', 'UI log buffer (lines)', 'int'], ['state_dir', 'State directory', 'text'],
  ] },
  { id: 'json', title: 'Advanced (JSON)' },
];

function getPath(o, p) { return p.split('.').reduce((x, k) => (x == null ? undefined : x[k]), o); }
function setPath(o, p, v) {
  const ks = p.split('.');
  let x = o;
  ks.slice(0, -1).forEach(k => { if (x[k] == null || typeof x[k] !== 'object') x[k] = {}; x = x[k]; });
  x[ks[ks.length - 1]] = v;
}

function fieldInput(obj, [path, label, type, help, options], ifaces) {
  const v = getPath(obj, path);
  let input;
  switch (type) {
    case 'bool':
      input = el('input', { type: 'checkbox', checked: !!v, onchange: e => setPath(obj, path, e.target.checked) });
      return el('label', { class: 'f' }, el('span', {}, label), el('div', {}, input, ' enabled'), help ? el('small', {}, help) : null);
    case 'int':
      input = el('input', { type: 'number', value: v == null ? '' : String(v), oninput: e => setPath(obj, path, e.target.value === '' ? 0 : Number(e.target.value)) });
      break;
    case 'list':
      input = el('input', { value: (v || []).join(', '), oninput: e => setPath(obj, path, e.target.value.split(',').map(s => s.trim()).filter(Boolean)) });
      break;
    case 'intlist':
      input = el('input', { value: (v || []).join(', '), oninput: e => setPath(obj, path, e.target.value.split(',').map(s => s.trim()).filter(Boolean).map(Number)) });
      break;
    case 'emerg':
      input = el('input', { value: (v || []).map(x => `${x.number}:${x.categories}`).join(', '),
        oninput: e => setPath(obj, path, e.target.value.split(',').map(s => s.trim()).filter(Boolean).map(s => { const [n, c] = s.split(':'); return { number: n.trim(), categories: Number(c || 31) }; })) });
      break;
    case 'select':
      input = el('select', { onchange: e => setPath(obj, path, e.target.value) }, options.map(o => el('option', { value: o }, o)));
      input.value = v || options[0];
      break;
    case 'iface':
      input = el('select', { onchange: e => setPath(obj, path, e.target.value) }, el('option', { value: '' }, '(default route)'),
        (ifaces || []).map(i => el('option', { value: i.name }, `${i.name} ${(i.addrs || []).join(' ')}`)));
      input.value = v || '';
      break;
    default:
      input = el('input', { value: v == null ? '' : String(v), oninput: e => setPath(obj, path, e.target.value) });
  }
  return el('label', { class: 'f' }, el('span', {}, label), input, help ? el('small', {}, help) : null);
}

function arrayEditor(cfg, spec, ifaces) {
  const wrap = el('div');
  const draw = () => {
    const arr = getPath(cfg, spec.path || spec.array) || [];
    setPath(cfg, spec.path || spec.array, arr);
    put(clear(wrap), 
      spec.title ? el('h3', {}, spec.title) : null,
      arr.map((item, i) => el('div', { class: 'rowcard' },
        el('div', { class: 'rowhead' }, el('span', {}, spec.label(item)),
          el('button', { class: 'small danger', onclick: () => { arr.splice(i, 1); draw(); } }, 'Remove')),
        el('div', { class: 'fields' }, spec.fields.map(f => fieldInput(item, f, ifaces))))),
      el('button', { class: 'small', onclick: () => { arr.push(JSON.parse(JSON.stringify(spec.template))); draw(); } }, 'Add'));
  };
  draw();
  return wrap;
}

VIEWS.config = async (main) => {
  const data = await api('GET', '/api/config');
  const cfg = data.config;
  const st = await api('GET', '/api/status').catch(() => null);
  const tabs = el('div', { class: 'tabs' });
  const pane = el('div', { class: 'card' });
  const msg = el('div', { style: 'margin-top:12px' });
  let current = SCHEMA[0].id;
  let jsonArea = null;
  const collect = () => {
    if (current === 'json' && jsonArea) return JSON.parse(jsonArea.value);
    return cfg;
  };
  const show = (id) => {
    if (current === 'json' && jsonArea) {
      try { Object.assign(cfg, JSON.parse(jsonArea.value)); } catch (e) { toast('JSON error: ' + e.message, true); return; }
    }
    current = id;
    tabs.querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.id === id));
    const sec = SCHEMA.find(s => s.id === id);
    clear(pane);
    if (id === 'json') {
      jsonArea = el('textarea', { spellcheck: 'false', class: 'json' });
      jsonArea.value = JSON.stringify(cfg, null, 2);
      put(pane, el('p', { style: 'margin-top:0;color:var(--muted)' }, 'Full configuration as stored in ', el('code', {}, data.path), '.'), jsonArea);
      return;
    }
    if (sec.intro) put(pane, el('p', { style: 'margin-top:0;color:var(--muted)' }, sec.intro));
    if (sec.array) put(pane, arrayEditor(cfg, sec, data.interfaces));
    if (sec.fields && !sec.array) put(pane, el('div', { class: 'fields' }, sec.fields.map(f => fieldInput(cfg, f, data.interfaces))));
    (sec.arrays || []).forEach(a => put(pane, arrayEditor(cfg, a, data.interfaces)));
  };
  SCHEMA.forEach(s => tabs.append(el('button', { 'data-id': s.id, onclick: () => show(s.id) }, s.title)));
  const validate = async () => {
    try {
      const r = await api('POST', '/api/config/validate', collect());
      put(clear(msg), pill('Valid', 'ok'), ' MME IP would be ', el('b', { class: 'mono' }, r.resolved.detection.ip), ' (', r.resolved.detection.method, ').');
    } catch (e) { put(clear(msg), pill('Invalid', 'bad'), ' ', e.message); }
  };
  const save = async () => {
    try {
      await api('PUT', '/api/config', collect());
      toast('Configuration saved');
      route();
    } catch (e) { put(clear(msg), pill('Not saved', 'bad'), ' ', e.message); }
  };
  put(main, header('Configuration', 'Changes are validated, saved to disk and applied on restart',
    el('button', { onclick: validate }, 'Validate'), el('button', { class: 'primary', onclick: save }, 'Save')),
  restartBanner(st), el('div', { class: 'card', style: 'margin-bottom:16px' }, el('div', { class: 'kv' },
    el('div', {}, 'Detected host IP'), el('div', {}, el('b', { class: 'mono' }, data.resolved.detection.ip), ' via ', data.resolved.detection.method,
      data.resolved.detection.interface ? ' on ' + data.resolved.detection.interface : ''),
    el('div', {}, 'Effective S1-MME'), el('div', { class: 'mono' }, (data.resolved.s1_ips || []).join(', ')),
    el('div', {}, 'Effective S11'), el('div', { class: 'mono' }, data.resolved.s11_ip))),
  tabs, pane, msg);
  show(current);
};

// ---------- logs ----------
const LEVEL_NAMES = { ERROR: 'Error', WARN: 'Warning', INFO: 'Info', DEBUG: 'Debug' };
const LEVEL_KIND = { ERROR: 'bad', WARN: 'warn', INFO: 'mute', DEBUG: 'mute' };
const LEVEL_NUM = { DEBUG: -4, INFO: 0, WARN: 4, ERROR: 8 };
function levelPill(lvl) { return pill(LEVEL_NAMES[lvl] || lvl, LEVEL_KIND[lvl] || 'mute'); }
function plural(n, one, many) { return `${n} ${n === 1 ? one : (many || one + 's')}`; }
function clock(ts) {
  const d = new Date(ts);
  const t = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return d.toDateString() === new Date().toDateString() ? t : d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ' ' + t;
}
function attrGrid(attrs) {
  const list = Object.entries(attrs || {}).sort(([a], [b]) => a.localeCompare(b));
  if (!list.length) return null;
  return el('div', { class: 'kv attrs' }, list.map(([k, v]) => [el('div', {}, k), el('div', { class: 'mono' }, v)]));
}
function imsiOrText(s) {
  return /^\d{14,15}$/.test(s) ? el('a', { class: 'mono', href: '#/ues/' + s }, s) : el('span', { class: 'mono' }, s);
}
// updateBadge shows the number of errors in the last hour next to Logs in the menu.
function updateBadge(r) {
  const a = document.querySelector('.primary-nav a[data-page="logs"]');
  if (!a) return;
  let b = a.querySelector('.nav-count');
  const n = r ? r.errors_last_hour : 0;
  if (!n) {
    if (b) b.remove();
    a.removeAttribute('title');
    return;
  }
  if (!b) { b = el('span', { class: 'nav-count' }); a.append(b); }
  b.textContent = n > 99 ? '99+' : String(n);
  a.title = plural(n, 'error') + ' in the last hour';
}

VIEWS.logs = async (main) => {
  const kpis = el('div', { class: 'grid kpis four' });
  const since = el('p', { class: 'sub' });
  const probBox = el('div');
  const failBox = el('div');
  const open = new Set(); // problems whose details are expanded, kept across refreshes

  let level = 'info', paused = false, held = [], lines = [];
  const segButtons = [['error', 'Errors'], ['warn', 'Warnings'], ['info', 'Info'], ['debug', 'Debug']]
    .map(([v, label]) => el('button', { type: 'button', 'data-v': v, onclick: () => { level = v; load(); } }, label));
  const seg = el('div', { class: 'seg', role: 'group', 'aria-label': 'Lowest level shown' }, segButtons);
  const q = el('input', { class: 'search', type: 'search', placeholder: 'Search messages and details', 'aria-label': 'Search the log' });
  const pause = el('button', { type: 'button', class: 'small' }, 'Pause');
  const note = el('p', { class: 'sub small-note' });
  const box = el('div', { class: 'loglist' });
  const logCard = el('div', { class: 'card', style: 'margin-top:16px' },
    el('div', { class: 'cardhead' }, el('h2', {}, 'Full log'),
      el('div', { class: 'actions' }, seg, q, pause, el('button', { type: 'button', class: 'small', onclick: () => download() }, 'Download'))),
    note, box);

  const clearCounts = async () => {
    if (!confirm('Reset the problem and failure counts? The log lines stay.')) return;
    await api('POST', '/api/problems/clear');
    toast('Counts cleared');
    drawProblems();
  };
  put(main, header('Logs', 'Problems first, grouped and explained in plain English. The full log is at the bottom.',
    el('button', { onclick: clearCounts }, 'Clear counts')),
  kpis,
  el('div', { class: 'card', style: 'margin-top:16px' }, el('h2', {}, 'Problems'), since, probBox),
  el('div', { class: 'card', style: 'margin-top:16px' }, el('h2', {}, 'Failed procedures'),
    el('p', { class: 'sub' }, 'Phones that were turned away or whose request failed, grouped by reason. Some reasons are normal, such as phones from other networks trying your cells.'),
    failBox),
  logCard);

  const problemCard = (p) => {
    const key = p.level + ' ' + p.msg;
    const active = p.last_hour > 0;
    const more = el('div', { class: 'prob-more' },
      p.check ? el('p', {}, el('b', {}, 'What to check: '), p.check) : null,
      el('p', { class: 'sub' }, `First seen ${clock(p.first)}. Details of the latest one:`),
      attrGrid(p.attrs) || el('p', { class: 'sub' }, 'No details.'),
      el('div', { class: 'actions', style: 'margin-top:10px' }, el('button', { class: 'small', onclick: () => showInLog(p) }, 'Show in log')));
    more.hidden = !open.has(key);
    const toggle = el('button', { type: 'button', class: 'linkish', 'aria-expanded': String(!more.hidden) }, more.hidden ? 'What to check and details' : 'Hide details');
    toggle.addEventListener('click', () => {
      more.hidden = !more.hidden;
      toggle.setAttribute('aria-expanded', String(!more.hidden));
      toggle.textContent = more.hidden ? 'What to check and details' : 'Hide details';
      if (more.hidden) open.delete(key); else open.add(key);
    });
    const subjects = (p.subjects || []).slice().reverse();
    return el('div', { class: 'prob ' + (p.level === 'ERROR' ? 'is-error' : 'is-warn') + (active ? '' : ' is-old') },
      el('div', { class: 'prob-head' },
        levelPill(p.level), el('b', { class: 'prob-msg' }, p.msg), el('span', { class: 'prob-area' }, p.area),
        el('span', { class: 'prob-stats' }, active ? `${p.last_hour} in the last hour` : `${p.count} earlier`, ', latest ', ago(p.last))),
      p.meaning ? el('p', { class: 'prob-meaning' }, p.meaning) : null,
      subjects.length ? el('p', { class: 'prob-subj' }, 'Affects ', subjects.map((s, i) => [i ? ', ' : '', imsiOrText(s)]),
        p.more_subjects ? ` and ${p.more_subjects} more` : '') : null,
      el('div', { class: 'prob-foot' }, toggle), more);
  };

  const failTable = (list) => table([
    ['Procedure', f => el('b', {}, f.label)],
    ['Reason', f => el('div', {},
      el('div', {}, f.cause_name, f.expected ? [' ', pill('usually normal', 'mute')] : null),
      f.meaning ? el('div', { class: 'sub small-note' }, f.meaning) : null,
      f.cause && f.detail ? el('div', { class: 'sub small-note' }, 'MME detail: ', f.detail) : null)],
    ['How often', f => el('div', { style: 'white-space:nowrap' },
      f.last_hour ? el('b', {}, `${f.last_hour} in the last hour`) : el('span', { class: 'sub' }, 'none in the last hour'),
      el('div', { class: 'sub small-note' }, `${f.count} in total`))],
    ['Last', f => el('span', { style: 'white-space:nowrap' }, ago(f.last))],
    ['Phones', f => {
      const ids = (f.imsis || []).slice().reverse();
      const rest = ids.length - 3 + (f.more_imsis || 0);
      return el('div', {}, ids.slice(0, 3).map((i, n) => [n ? el('br') : null, imsiOrText(i)]),
        rest > 0 ? el('div', { class: 'sub small-note' }, `and ${rest} more`) : null);
    }],
  ], list);

  const kpi = (label, v, kind) => el('div', { class: 'card kpi' + (kind ? ' ' + kind : '') }, el('div', { class: 'v' }, v), el('div', { class: 'l' }, label));
  const drawProblems = async () => {
    const r = await api('GET', '/api/problems');
    updateBadge(r);
    put(clear(kpis),
      kpi('Errors in the last hour', String(r.errors_last_hour), r.errors_last_hour ? 'is-bad' : ''),
      kpi('Warnings in the last hour', String(r.warnings_last_hour), r.warnings_last_hour ? 'is-warn' : ''),
      kpi('Failed procedures in the last hour', String(r.failures_last_hour), ''),
      kpi('Last error', r.last_error ? ago(r.last_error) : 'never', ''));
    put(clear(since), `Warnings and errors grouped by message since ${clock(r.since)}. Errors come first. Problems not seen in the last hour are faded.`);
    const probs = r.problems || [];
    put(clear(probBox), probs.length ? probs.map(problemCard)
      : el('div', { class: 'empty' }, pill('All clear', 'ok'), ` No warnings or errors since ${clock(r.since)}.`));
    const fails = r.failures || [];
    put(clear(failBox), fails.length ? failTable(fails) : el('div', { class: 'empty' }, `No failed procedures since ${clock(r.failures_since)}.`));
  };

  const keyAttrs = ['imsi', 'enb', 'peer', 'gateway', 'sgw', 'pgw', 'procedure', 'cause', 'err', 'apn', 'msg'];
  const row = (e) => {
    const attrs = Object.entries(e.attrs || {});
    const shown = attrs.filter(([k]) => keyAttrs.includes(k)).slice(0, 5);
    const r = el('div', { class: 'lg lg-' + String(e.level).toLowerCase(), tabindex: '0', role: 'button', 'aria-expanded': 'false' },
      el('span', { class: 'lg-time', title: new Date(e.time).toISOString() }, clock(e.time)),
      levelPill(e.level),
      el('span', { class: 'lg-body' }, el('span', { class: 'lg-msg' }, e.msg),
        shown.map(([k, v]) => el('span', { class: 'chip' }, el('i', {}, k), ' ', v)),
        attrs.length > shown.length ? el('span', { class: 'chip' }, `${attrs.length - shown.length} more`) : null));
    const toggle = () => {
      const next = r.nextSibling;
      if (next && next.classList.contains('lg-detail')) {
        next.remove();
        r.setAttribute('aria-expanded', 'false');
        return;
      }
      const copy = el('button', { type: 'button', class: 'small' }, 'Copy as JSON');
      copy.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        try { await navigator.clipboard.writeText(JSON.stringify(e, null, 2)); toast('Copied'); } catch (x) { toast('Copying is not available here', true); }
      });
      r.after(el('div', { class: 'lg-detail' }, attrGrid(e.attrs) || el('div', { class: 'sub' }, 'No details.'),
        el('div', { class: 'actions', style: 'margin-top:8px' }, copy)));
      r.setAttribute('aria-expanded', 'true');
    };
    r.addEventListener('click', toggle);
    r.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(); } });
    return r;
  };
  const passes = (e) => (LEVEL_NUM[e.level] ?? 0) >= LEVEL_NUM[level.toUpperCase()] &&
    (!q.value || JSON.stringify(e).toLowerCase().includes(q.value.toLowerCase()));
  const setNote = () => put(clear(note), plural(lines.length, 'line') + ' shown',
    paused ? `, paused with ${plural(held.length, 'new line')} waiting` : ', new lines appear as they happen',
    '. Click a line for all its details.');
  const load = async () => {
    segButtons.forEach(b => { b.classList.toggle('on', b.dataset.v === level); b.setAttribute('aria-pressed', String(b.dataset.v === level)); });
    lines = await api('GET', `/api/logs?n=1000&level=${level}&q=${encodeURIComponent(q.value)}`);
    held = [];
    put(clear(box), lines.length ? lines.map(row) : el('div', { class: 'empty' }, 'No log lines match.'));
    box.scrollTop = box.scrollHeight;
    setNote();
  };
  const append = (e) => {
    const stick = box.scrollTop + box.clientHeight >= box.scrollHeight - 30;
    if (box.firstChild && box.firstChild.classList.contains('empty')) clear(box);
    lines.push(e);
    box.append(row(e));
    while (lines.length > 1500) {
      lines.shift();
      box.firstChild.remove();
      if (box.firstChild && box.firstChild.classList.contains('lg-detail')) box.firstChild.remove();
    }
    if (stick) box.scrollTop = box.scrollHeight;
  };
  pause.addEventListener('click', () => {
    paused = !paused;
    pause.textContent = paused ? 'Resume' : 'Pause';
    if (!paused) { held.forEach(append); held = []; }
    setNote();
  });
  let typing;
  q.addEventListener('input', () => { clearTimeout(typing); typing = setTimeout(load, 250); });
  const showInLog = (p) => {
    level = p.level === 'ERROR' ? 'error' : 'warn';
    q.value = p.msg;
    load().then(() => logCard.scrollIntoView({ behavior: 'smooth', block: 'start' }));
  };
  const download = () => {
    const blob = new Blob([lines.map(e => JSON.stringify(e)).join('\n') + '\n'], { type: 'application/x-ndjson' });
    const stamp = new Date().toISOString().slice(0, 19).replace('T', '-').replace(/:/g, '');
    const a = el('a', { href: URL.createObjectURL(blob), download: `hyperion-mme-log-${stamp}.jsonl` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  await Promise.all([drawProblems(), load()]);
  state.timer = setInterval(() => drawProblems().catch(() => {}), 10000);
  state.logSource = new EventSource('/api/logs/stream');
  state.logSource.onmessage = (m) => {
    const e = JSON.parse(m.data);
    if (!passes(e)) return;
    if (paused) {
      held.push(e);
      if (held.length > 1500) held.shift();
    } else {
      append(e);
    }
    setNote();
  };
};

// ---------- system ----------
VIEWS.system = async (main) => {
  const s = await api('GET', '/api/system');
  const lvl = el('select', { onchange: async e => { await api('POST', '/api/system/loglevel', { level: e.target.value }); toast('Log level set to ' + e.target.value); } },
    ['debug', 'info', 'warn', 'error'].map(l => el('option', { value: l }, l)));
  lvl.value = s.log_level.toLowerCase();
  const cur = el('input', { type: 'password', autocomplete: 'current-password' });
  const nw = el('input', { type: 'password', autocomplete: 'new-password' });
  const file = el('input', { type: 'file', accept: '.json,application/json' });
  put(main, header('System', s.hostname),
    el('div', { class: 'grid two' },
      el('div', { class: 'card' }, el('h2', {}, 'Host'), el('div', { class: 'kv' },
        el('div', {}, 'Hostname'), el('div', {}, s.hostname), el('div', {}, 'OS'), el('div', {}, s.os || none('unknown')),
        el('div', {}, 'Kernel'), el('div', {}, s.kernel), el('div', {}, 'CPUs / load'), el('div', {}, `${s.cpus} / ${s.load}`),
        el('div', {}, 'MME IP (auto)'), el('div', {}, el('b', { class: 'mono' }, s.resolved.detection.ip), ' via ', s.resolved.detection.method),
        el('div', {}, 'Version'), el('div', {}, `${s.version} ${s.commit || ''} (${s.go})`),
        el('div', {}, 'Process'), el('div', {}, `pid ${s.pid}, ${s.heap_mb} MiB heap, ${s.goroutines} goroutines`),
        el('div', {}, 'Config file'), el('div', { class: 'mono' }, s.config_path),
        el('div', {}, 'Log level'), el('div', {}, lvl)),
        el('div', { class: 'actions', style: 'margin-top:14px' },
          el('button', { class: 'danger', onclick: restartNow }, 'Restart MME'),
          el('button', { onclick: async () => {
            const d = await api('GET', '/api/config');
            const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(d.config, null, 2)], { type: 'application/json' })), download: 'hyperion-mme-config.json' });
            document.body.append(a); a.click(); a.remove();
          } }, 'Export config'),
          el('button', { onclick: () => file.click() }, 'Import config'))),
      el('div', { class: 'card' }, el('h2', {}, 'Interfaces'), table([
        ['Name', i => el('b', {}, i.name)], ['State', i => i.up ? pill('up', 'ok') : pill('down', 'mute')],
        ['Addresses', i => el('span', { class: 'mono' }, (i.addrs || []).join(', '))]], s.interfaces || []))),
    el('div', { class: 'card', style: 'margin-top:16px;max-width:520px' }, el('h2', {}, 'Change admin password'),
      el('label', { class: 'f' }, el('span', {}, 'Current password'), cur),
      el('label', { class: 'f' }, el('span', {}, 'New password'), nw, el('small', {}, 'At least 8 characters. Other signed-in sessions are signed out.')),
      el('button', { class: 'primary', onclick: async () => {
        try {
          await api('POST', '/api/system/password', { current: cur.value, new: nw.value });
          cur.value = nw.value = '';
          toast('Password changed');
        } catch (e) { toast(e.message, true); }
      } }, 'Change password')));
  file.addEventListener('change', async () => {
    const f = file.files[0];
    if (!f) return;
    try { await api('PUT', '/api/config', JSON.parse(await f.text())); toast('Configuration imported; restart to apply'); } catch (e) { toast(e.message, true); }
  });
};

// ---------- boot ----------
(async () => {
  try {
    const s = await api('GET', '/api/session');
    state.user = s.user;
    if (s.must_change) showSetPassword(); else renderShell();
  } catch (e) {
    showLogin();
  }
})();
