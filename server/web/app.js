'use strict';
// Minimal console SPA. All dynamic text goes through textContent (no innerHTML).
const API = '/api/v1/console';
const $ = (s, r = document) => r.querySelector(s);
let key = sessionStorage.getItem('edr_key') || '';

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}

function toast(msg, err) {
  const t = $('#toast'); t.textContent = msg; t.className = err ? 'err' : ''; t.style.display = 'block';
  clearTimeout(toast.t); toast.t = setTimeout(() => t.style.display = 'none', 5000);
}

async function api(path, opts = {}) {
  const res = await fetch(API + path, { ...opts, headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json', ...(opts.headers || {}) } });
  const text = await res.text();
  let data = {}; try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text.slice(0, 200) }; }
  if (res.status === 401) { signOut(); throw new Error('unauthorized'); }
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}
const post = (p, body) => api(p, { method: 'POST', body: JSON.stringify(body || {}) });

const SEV = ['info', 'low', 'medium', 'high', 'critical'];
const sevBadge = n => h('span', { class: 'badge sev' + n }, SEV[n] || n);
const ts = s => s ? new Date(s).toLocaleString() : '';
const pretty = o => JSON.stringify(typeof o === 'string' ? JSON.parse(o) : o, null, 2);

// ---------- views ----------
const views = { agents: viewAgents, alerts: viewAlerts, events: viewEvents, commands: viewCommands, rules: viewRules };
let current = 'alerts';

function nav() {
  const n = $('#nav'); n.replaceChildren();
  for (const name of Object.keys(views)) n.append(h('button', { class: name === current ? 'active' : '', onclick: () => { current = name; render(); } }, name[0].toUpperCase() + name.slice(1)));
}

async function render() {
  nav();
  const main = $('#main'); main.replaceChildren();
  $('#logout').hidden = !key;
  if (!key) return login(main);
  try { await views[current](main); } catch (e) { if (e.message !== 'unauthorized') toast(e.message, true); }
}

function login(main) {
  const inp = h('input', { type: 'password', placeholder: 'API key', autocomplete: 'off' });
  main.append(h('div', { class: 'panel login' }, h('h3', {}, 'Sign in'), h('div', { class: 'muted' }, 'Enter a console API key. It is kept in this tab only.'), inp,
    h('button', { class: 'primary', onclick: async () => { key = inp.value.trim(); sessionStorage.setItem('edr_key', key); try { await api('/status'); render(); } catch (e) { toast(e.message, true); signOut(); } } }, 'Sign in')));
}
function signOut() { key = ''; sessionStorage.removeItem('edr_key'); render(); }
$('#logout').addEventListener('click', signOut);

async function viewAgents(main) {
  const { agents } = await api('/agents');
  const st = await api('/status');
  $('#status').textContent = `sink ${st.sink} | ai ${st.ai_enabled ? st.ai_provider : 'off'} | rules v${st.rules_version}`;
  main.append(h('table', {}, h('thead', {}, h('tr', {}, ['Hostname', 'OS', 'Version', 'Status', 'Last seen', 'Rules', 'Queue', 'ID'].map(x => h('th', {}, x)))),
    h('tbody', {}, agents.map(a => h('tr', { class: 'click', onclick: () => { current = 'commands'; window.selectedAgent = a.id; render(); } },
      h('td', {}, a.hostname), h('td', {}, a.os + ' ' + a.arch), h('td', {}, a.agent_version), h('td', {}, a.status + (a.isolated ? ' (isolated)' : '')),
      h('td', {}, ts(a.last_seen)), h('td', {}, a.rules_version), h('td', {}, a.queue_depth), h('td', { class: 'mono' }, a.id))))));
  if (!agents.length) main.append(h('p', { class: 'muted' }, 'No agents enrolled yet. Create a token with: edr-server token create'));
}

async function viewAlerts(main) {
  const status = h('select', {}, ['open', 'acked', 'closed', ''].map(s => h('option', { value: s }, s || 'all')));
  const detail = h('div', {});
  const tbody = h('tbody', {});
  async function load() {
    const { alerts } = await api('/alerts?limit=200' + (status.value ? '&status=' + status.value : ''));
    tbody.replaceChildren(...alerts.map(a => h('tr', { class: 'click', onclick: () => show(a.id) },
      h('td', {}, sevBadge(a.severity)), h('td', {}, a.title), h('td', {}, a.hostname), h('td', {}, a.source), h('td', {}, a.status),
      h('td', {}, a.ai_triage ? (typeof a.ai_triage === 'string' ? JSON.parse(a.ai_triage) : a.ai_triage).verdict : ''), h('td', {}, ts(a.created_at)))));
  }
  async function show(id) {
    const a = await api('/alerts/' + id);
    const tri = a.ai_triage ? (typeof a.ai_triage === 'string' ? JSON.parse(a.ai_triage) : a.ai_triage) : null;
    const triBtn = h('button', { class: 'primary', onclick: async () => { triBtn.disabled = true; triBtn.textContent = 'Analyzing...'; try { await post(`/alerts/${id}/triage`); show(id); } catch (e) { toast(e.message, true); triBtn.disabled = false; triBtn.textContent = 'AI triage'; } } }, tri ? 'Re-run AI triage' : 'AI triage');
    detail.replaceChildren(h('div', { class: 'panel' },
      h('div', { class: 'row' }, h('strong', {}, a.title), sevBadge(a.severity), h('span', { class: 'muted' }, a.rule_id),
        h('span', { style: 'flex:1' }), triBtn,
        h('button', { onclick: async () => { await post(`/alerts/${id}/ack`); toast('acknowledged'); load(); show(id); } }, 'Acknowledge'),
        h('button', { onclick: async () => { await post(`/alerts/${id}/close`); toast('closed'); load(); show(id); } }, 'Close')),
      h('div', { class: 'kv' }, h('b', {}, 'Host'), h('span', {}, a.hostname), h('b', {}, 'Agent'), h('span', { class: 'mono' }, a.agent_id),
        h('b', {}, 'MITRE'), h('span', {}, (a.mitre || []).join(', ')), h('b', {}, 'Created'), h('span', {}, ts(a.created_at)), h('b', {}, 'SHA256'), h('span', { class: 'mono' }, a.sha256 || '')),
      tri ? h('div', { class: 'panel' }, h('div', { class: 'row' }, h('strong', {}, 'AI triage'), h('span', { class: 'badge' }, tri.verdict + ' ' + tri.confidence + '%'), h('span', { class: 'muted' }, tri.source + (tri.model ? ' / ' + tri.model : ''))),
        h('p', {}, tri.summary), tri.mitre && tri.mitre.length ? h('p', { class: 'muted' }, 'MITRE: ' + tri.mitre.join(', ')) : null,
        h('b', {}, 'Recommended actions (advisory, nothing is executed automatically)'), h('ul', {}, (tri.recommended_actions || []).map(x => h('li', {}, x)))) : null,
      a.event ? h('pre', { class: 'mono' }, pretty(a.event)) : null));
  }
  status.addEventListener('change', load);
  main.append(h('div', { class: 'row' }, h('label', {}, 'Status ', status), h('button', { onclick: load }, 'Refresh')),
    h('table', {}, h('thead', {}, h('tr', {}, ['Sev', 'Title', 'Host', 'Source', 'Status', 'AI', 'Created'].map(x => h('th', {}, x)))), tbody), detail);
  await load();
}

async function viewEvents(main) {
  const q = h('input', { placeholder: 'free text', size: 24 });
  const cls = h('select', {}, ['', 'process_activity', 'file_activity', 'network_activity', 'dns_activity', 'module_activity', 'registry_activity', 'script_activity', 'authentication', 'browser_activity', 'detection_finding', 'response_action'].map(c => h('option', { value: c }, c || 'any class')));
  const agent = h('input', { placeholder: 'agent id', size: 36 });
  const field = h('input', { placeholder: 'field e.g. process.name', size: 22, list: 'fields' });
  const op = h('select', {}, ['eq', 'contains', 'startswith', 'endswith', 'ne', 'in', 'gte', 'lte'].map(o => h('option', {}, o)));
  const val = h('input', { placeholder: 'value', size: 20 });
  const hours = h('select', {}, [['1', 'last hour'], ['24', 'last 24h'], ['168', 'last 7d'], ['720', 'last 30d']].map(([v, l]) => h('option', { value: v, selected: v === '24' }, l)));
  const out = h('div', {});
  const ask = h('input', { placeholder: 'Ask in plain English, e.g. powershell with encoded commands on windows', size: 60 });
  const dl = h('datalist', { id: 'fields' }, ['agent_id', 'hostname', 'os', 'class', 'activity', 'severity', 'process.uid', 'process.name', 'process.path', 'process.cmd_line', 'process.user', 'process.sha256', 'file.path', 'file.sha256', 'network.dst_ip', 'network.dst_port', 'network.hostname', 'dns.query', 'registry.key', 'browser.domain', 'finding.rule_id'].map(f => h('option', { value: f })));

  function table(events) {
    out.replaceChildren(h('div', { class: 'muted' }, events.length + ' events'), h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'Host', 'Class', 'Activity', 'Sev', 'Process', 'Detail'].map(x => h('th', {}, x)))),
      h('tbody', {}, events.map(raw => { const e = typeof raw === 'string' ? JSON.parse(raw) : raw; const detail = (e.process && e.process.cmd_line) || (e.file && e.file.path) || (e.network && (e.network.dst_ip + ':' + e.network.dst_port)) || (e.dns && e.dns.query) || (e.finding && e.finding.rule_title) || '';
        return h('tr', { class: 'click', onclick: ev => { const n = ev.currentTarget.nextSibling; if (n && n.dataset.raw) n.remove(); else ev.currentTarget.after(h('tr', { 'data-raw': '1' }, h('td', { colspan: 7 }, h('pre', { class: 'mono' }, pretty(e))))); } },
          h('td', {}, ts(e.time)), h('td', {}, e.hostname), h('td', {}, e.class), h('td', {}, e.activity), h('td', {}, sevBadge(e.severity)), h('td', {}, e.process ? e.process.name : ''), h('td', { class: 'mono' }, detail.slice(0, 160))); }))));
  }
  async function search() {
    const filters = [];
    if (cls.value) filters.push({ field: 'class', op: 'eq', value: cls.value });
    if (agent.value) filters.push({ field: 'agent_id', op: 'eq', value: agent.value.trim() });
    if (field.value && val.value) filters.push(op.value === 'in' ? { field: field.value, op: 'in', values: val.value.split(',') } : { field: field.value, op: op.value, value: val.value });
    const to = new Date(), from = new Date(to - Number(hours.value) * 3600e3);
    const r = await post('/events/search', { from: from.toISOString(), to: to.toISOString(), text: q.value, filters, limit: 200 });
    table(r.events);
  }
  async function hunt() {
    if (!ask.value) return;
    const r = await post('/ai/hunt', { question: ask.value, run: true });
    toast('AI query: ' + r.hunt.explanation);
    out.replaceChildren(h('pre', { class: 'mono' }, JSON.stringify(r.hunt, null, 2)));
    if (r.events) table(r.events);
  }
  main.append(dl, h('div', { class: 'row' }, hours, cls, agent, q, field, op, val, h('button', { class: 'primary', onclick: () => search().catch(e => toast(e.message, true)) }, 'Search')),
    h('div', { class: 'row' }, ask, h('button', { onclick: () => hunt().catch(e => toast(e.message, true)) }, 'AI hunt'), h('span', { class: 'muted' }, 'AI only builds a filter; results come from the normal search.')), out);
  await search().catch(e => toast(e.message, true));
}

async function viewCommands(main) {
  const { agents } = await api('/agents');
  const agent = h('select', {}, agents.map(a => h('option', { value: a.id, selected: a.id === window.selectedAgent }, a.hostname + ' (' + a.id.slice(0, 8) + ')')));
  const type = h('select', {}, ['kill_process', 'quarantine_file', 'isolate_host', 'release_host', 'collect_file', 'update_rules'].map(t => h('option', {}, t)));
  const args = h('textarea', { rows: 3, cols: 60, class: 'mono', placeholder: '{"pid": 1234}' });
  const hist = h('div', {});
  const hint = { kill_process: '{"pid": 1234}', quarantine_file: '{"path": "/tmp/bad.bin"}', isolate_host: '{}', release_host: '{}', collect_file: '{"path": "/tmp/x", "max_bytes": 1048576}', update_rules: '{}' };
  type.addEventListener('change', () => { args.value = hint[type.value]; }); args.value = hint[type.value];
  async function load() {
    if (!agent.value) return;
    const { commands } = await api(`/agents/${agent.value}/commands?limit=30`);
    hist.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['Issued', 'Type', 'Args', 'Status', 'Output'].map(x => h('th', {}, x)))), h('tbody', {}, commands.map(c =>
      h('tr', {}, h('td', {}, ts(c.issued_at)), h('td', {}, c.type), h('td', { class: 'mono' }, JSON.stringify(c.args)), h('td', {}, c.status), h('td', { class: 'mono' }, (c.output || '').slice(0, 200)))))));
  }
  async function issue() {
    let a; try { a = JSON.parse(args.value || '{}'); } catch { return toast('args is not valid JSON', true); }
    if (['kill_process', 'isolate_host', 'quarantine_file'].includes(type.value) && !confirm(`Issue ${type.value} to this host?`)) return;
    const c = await post(`/agents/${agent.value}/commands`, { type: type.value, args: a });
    toast('queued ' + c.id); load();
  }
  agent.addEventListener('change', load);
  main.append(h('div', { class: 'panel' }, h('div', { class: 'row' }, agent, type, h('button', { class: 'danger', onclick: () => issue().catch(e => toast(e.message, true)) }, 'Issue command'), h('button', { onclick: load }, 'Refresh')), args,
    h('div', { class: 'muted' }, 'Commands are delivered on the next agent heartbeat and expire after 1 hour.')), hist);
  await load();
}

async function viewRules(main) {
  const { versions, server_side_rules } = await api('/rules');
  main.append(h('p', { class: 'muted' }, `${server_side_rules} server-side Sigma rules active. Upload signed bundles with POST ${API}/rules (see README).`),
    h('table', {}, h('thead', {}, h('tr', {}, ['Version', 'Signed at', 'Sigma', 'YARA', 'Uploaded by'].map(x => h('th', {}, x)))),
      h('tbody', {}, versions.map(v => h('tr', {}, h('td', {}, v.version), h('td', {}, v.signed_at), h('td', {}, v.sigma_count), h('td', {}, v.yara_count), h('td', {}, v.uploaded_by))))));
}

render();
