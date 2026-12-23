/* The Bowery — browser console.
 *
 * One rule runs through this file: nothing from the API is ever
 * assigned to innerHTML. Every value here — a rationale, an argv, a
 * path, a peer's verdict — was written by, or shaped by, a process on
 * a monitored host. That is the same trust boundary the notification
 * email draws, and it is drawn here by construction: `el()` sets
 * textContent, and the only markup is built from literals in this
 * file.
 */
'use strict';

const $ = (sel) => document.querySelector(sel);
const state = {
  pane: 'query', alerts: [], selected: null, mesh: null, sim: null,
  meshView: 'map', meshZoom: 'auto', meshBounds: null, meshEffectiveBounds: null,
  meshSelected: null, meshPanCleanup: null,
  chatTurns: [], chatBusy: false, chatInfo: null,
  schema: { tables: [], examples: [], columns_from: '' },
  hunts: [], hunt: null, huntValues: {}, huntGenerated: '',
  table: null, fields: [], orderBy: '', orderDir: 'DESC', limit: 100,
  generated: '', dirty: false,
};

/* ---------- tiny DOM helpers (textContent only) ---------- */

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}
function svgEl(tag, attrs) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const k in attrs) n.setAttribute(k, attrs[k]);
  return n;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

/* ---------- status + fetch ---------- */

function setStatus(kind, text) {
  const s = $('#status');
  s.className = 'status' + (kind ? ' ' + kind : '');
  $('#status-text').textContent = text;
}

async function api(path, opts) {
  setStatus('busy', 'working…');
  try {
    const res = await fetch(path, opts);
    const body = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
    setStatus('ok', 'ok');
    return body;
  } catch (e) {
    setStatus('err', String(e.message || e));
    throw e;
  }
}
const getJSON = (p) => api(p);
const postJSON = (p, body) => api(p, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});

function showError(container, e) {
  clear(container);
  container.appendChild(el('pre', 'err', String(e.message || e)));
}

/* ---------- table rendering ---------- */

function renderTable(container, table) {
  clear(container);
  if (!table.columns.length) {
    container.appendChild(el('p', 'muted', 'no columns returned'));
    return;
  }
  const multiAgent = table.agents.some((a) => a !== '');
  const names = table.agent_names || [];
  const t = el('table');
  const thead = el('thead');
  const hr = el('tr');
  if (multiAgent) hr.appendChild(el('th', null, 'agent'));
  table.columns.forEach((c) => hr.appendChild(el('th', null, c)));
  thead.appendChild(hr);
  t.appendChild(thead);

  const tb = el('tbody');
  table.rows.forEach((row, i) => {
    const tr = el('tr');
    if (multiAgent) {
      // The operator's nickname, with the fingerprint on hover. The
      // name is manifest-only — no agent knows it and no table carries
      // it — so this is the one place it can be attached.
      const label = names[i] && names[i] !== '?' ? names[i] : (table.agents[i] || '—');
      const cell = el('td', 'agentcol', label);
      if (table.agents[i]) cell.title = table.agents[i] + (names[i] === '?' ? ' (not in your peer manifest)' : '');
      tr.appendChild(cell);
    }
    row.forEach((v) => {
      if (v === null) { tr.appendChild(el('td', 'null', 'NULL')); return; }
      const num = typeof v === 'number';
      tr.appendChild(el('td', num ? 'num' : null, num ? v : String(v)));
    });
    tb.appendChild(tr);
  });
  t.appendChild(tb);
  container.appendChild(t);
  if (!table.rows.length) container.appendChild(el('p', 'muted', 'no rows'));
}

async function loadTable(container, name, fanout) {
  try {
    const q = `/api/table/${encodeURIComponent(name)}?limit=500${fanout ? '&fanout=true' : ''}`;
    renderTable(container, await getJSON(q));
  } catch (e) { showError(container, e); }
}

/* ---------- Query pane ---------- */

/* ---------- table browser + query builder ----------
 *
 * The draft is generated from the fields, and the textarea stays
 * editable: a builder that owns the text would make every query it
 * cannot express impossible, and most interesting queries are joins
 * and expressions no field picker is going to produce. So the builder
 * writes a starting point, and the moment you type the badge says the
 * two have diverged.
 */

function sqlName(n) {
  // Identifiers come from the schema the agent reported, never from
  // typing, so quoting is belt-and-braces rather than the barrier.
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(n) ? n : '"' + n.replace(/"/g, '""') + '"';
}

function sqlLit(value, ty) {
  const numeric = /INT|REAL|NUM|FLOA|DOUB/i.test(ty || '');
  if (numeric && value.trim() !== '' && !Number.isNaN(Number(value))) return value.trim();
  // Doubling the quote is the SQLite escape. The agent enforces
  // read-only on its side; this is about not generating broken SQL.
  return "'" + value.replace(/'/g, "''") + "'";
}

function buildDraft() {
  const t = state.table;
  if (!t) return '';
  const picked = state.fields.filter((f) => f.checked).map((f) => sqlName(f.name));
  const select = picked.length ? picked.join(', ') : '*';

  const where = state.fields
    .filter((f) => f.value && f.value.trim() !== '')
    .map((f) => {
      const c = sqlName(f.name);
      if (f.op === 'contains') return `${c} LIKE ${sqlLit('%' + f.value + '%', 'TEXT')}`;
      return `${c} ${f.op} ${sqlLit(f.value, f.ty)}`;
    });

  let sql = `SELECT ${select}\n  FROM ${sqlName(t.name)}`;
  if (where.length) sql += `\n WHERE ${where.join('\n   AND ')}`;
  if (state.orderBy) sql += `\n ORDER BY ${sqlName(state.orderBy)} ${state.orderDir}`;
  sql += `\n LIMIT ${state.limit}`;
  return sql;
}

function applyDraft(run) {
  const sql = buildDraft();
  if (!sql) return;
  state.generated = sql;
  $('#q-sql').value = sql;
  setDirty(false);
  if (run) runQuery();
}

function setDirty(on) {
  state.dirty = on;
  $('#q-dirty').hidden = !on;
  $('#q-rebuild').hidden = !on;
}

function renderTableList() {
  const box = $('#t-list');
  clear(box);
  const needle = $('#t-search').value.trim().toLowerCase();
  const shown = state.schema.tables.filter(
    (t) => !needle || t.name.toLowerCase().includes(needle) || t.about.toLowerCase().includes(needle)
  );
  if (!shown.length) {
    box.appendChild(el('p', 'muted', 'nothing matches'));
    return;
  }
  shown.forEach((t) => {
    const row = el('div', 'trow' + (state.table && state.table.name === t.name ? ' sel' : ''));
    row.appendChild(el('span', 'tn', t.name.replace(/^bowery_/, '')));
    row.appendChild(el('span', 'tc', String(t.columns.length)));
    row.title = t.about;
    row.addEventListener('click', () => selectTable(t));
    box.appendChild(row);
  });
}

function selectTable(t) {
  state.table = t;
  // Everything resets with the table: a filter on a column that no
  // longer exists would silently produce an error instead of a query.
  state.fields = t.columns.map((c) => ({ name: c.name, ty: c.ty, checked: false, op: 'contains', value: '' }));
  state.orderBy = '';
  state.orderDir = 'DESC';
  state.limit = 100;
  renderTableList();
  renderBuilder();
  // Clicking a table browses it. That is the point of a browser.
  applyDraft(true);
}

function renderBuilder() {
  const b = $('#builder');
  clear(b);
  const t = state.table;
  if (!t) {
    b.appendChild(el('p', 'muted', 'Pick a table on the left to browse it, then tick the fields you want.'));
    return;
  }
  b.appendChild(el('h3', null, t.name));
  b.appendChild(el('p', 'about', t.about));

  const ctl = el('div', 'bctl');

  const all = el('button', 'ghost', 'all fields');
  all.addEventListener('click', () => {
    const every = state.fields.every((f) => f.checked);
    state.fields.forEach((f) => { f.checked = !every; });
    renderBuilder();
    applyDraft(false);
  });
  ctl.appendChild(all);

  const ordLabel = el('label', null, 'order by');
  const ord = el('select');
  ord.appendChild(el('option', null, '—'));
  t.columns.forEach((c) => {
    const o = el('option', null, c.name);
    o.value = c.name;
    if (c.name === state.orderBy) o.selected = true;
    ord.appendChild(o);
  });
  ord.addEventListener('change', () => {
    state.orderBy = ord.value === '—' ? '' : ord.value;
    applyDraft(false);
  });
  ordLabel.appendChild(ord);
  ctl.appendChild(ordLabel);

  const dir = el('button', 'ghost', state.orderDir);
  dir.addEventListener('click', () => {
    state.orderDir = state.orderDir === 'DESC' ? 'ASC' : 'DESC';
    dir.textContent = state.orderDir;
    applyDraft(false);
  });
  ctl.appendChild(dir);

  const limLabel = el('label', null, 'limit');
  const lim = el('input');
  lim.type = 'number';
  lim.min = '1';
  lim.value = String(state.limit);
  lim.addEventListener('change', () => {
    const n = Number(lim.value);
    state.limit = Number.isFinite(n) && n > 0 ? Math.min(n, 5000) : 100;
    lim.value = String(state.limit);
    applyDraft(false);
  });
  limLabel.appendChild(lim);
  ctl.appendChild(limLabel);

  const go = el('button', 'primary', 'browse');
  go.addEventListener('click', () => applyDraft(true));
  ctl.appendChild(go);
  b.appendChild(ctl);

  const grid = el('div', 'fields');
  state.fields.forEach((f) => {
    const row = el('div', 'field');
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = f.checked;
    cb.id = 'f-' + f.name;
    cb.addEventListener('change', () => { f.checked = cb.checked; applyDraft(false); });
    row.appendChild(cb);

    const name = el('label', 'fn', f.name);
    name.setAttribute('for', cb.id);
    row.appendChild(name);
    if (f.ty) row.appendChild(el('span', 'ft', f.ty));
    row.appendChild(el('span', 'fspacer'));

    const op = el('select', 'fop');
    ['contains', '=', '!=', '>', '<'].forEach((o) => {
      const opt = el('option', null, o);
      opt.value = o;
      if (o === f.op) opt.selected = true;
      op.appendChild(opt);
    });
    op.addEventListener('change', () => { f.op = op.value; applyDraft(false); });
    row.appendChild(op);

    const val = el('input', 'fval');
    val.placeholder = 'filter';
    val.value = f.value;
    val.addEventListener('input', () => { f.value = val.value; });
    val.addEventListener('change', () => applyDraft(false));
    val.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { f.value = val.value; applyDraft(true); }
    });
    row.appendChild(val);

    grid.appendChild(row);
  });
  b.appendChild(grid);
}

function buildExamples() {
  const box = $('#q-examples');
  clear(box);
  state.schema.examples.forEach((ex) => {
    const c = el('button', 'chip', ex.question);
    c.title = ex.sql;
    c.addEventListener('click', () => {
      $('#q-sql').value = ex.sql;
      setDirty(true);
      runQuery();
    });
    box.appendChild(c);
  });
}

async function loadSchema() {
  try {
    state.schema = await getJSON('/api/schema');
    $('#schema-source').textContent =
      `${state.schema.tables.length} tables · field lists confirmed on browse`;
    renderTableList();
    buildExamples();
  } catch (e) {
    showError($('#t-list'), e);
  }
}

async function runQuery() {
  const out = $('#q-result');
  try {
    const t = await postJSON('/api/query', {
      sql: $('#q-sql').value,
      fanout: $('#q-fanout').checked,
    });
    renderTable(out, t);
    adoptColumns(t.columns);
  } catch (e) { showError(out, e); }
}

/* The agent's own column list, taken from the result it just returned.
 *
 * This is the authoritative source. The catalogue's lists are
 * hand-maintained and have been wrong — nine of seventeen examples
 * once errored against a real agent because the columns were written
 * from memory — and `pragma_table_info` is refused outright by the
 * agent's authorizer, which is a hardening control worth keeping. A
 * SELECT reports what it returned, so browsing a table is also how the
 * browser learns its shape.
 *
 * Only adopted for a plain `SELECT *` of the selected table: the
 * columns of a projection or a join describe the query, not the table,
 * and feeding those back into the field picker would quietly shrink it
 * to whatever was last asked for.
 */
function adoptColumns(cols) {
  const t = state.table;
  if (!t || !cols || !cols.length) return;
  if (!state.fields.every((f) => !f.checked)) return;
  const known = new Set(state.fields.map((f) => f.name));
  const differs = cols.length !== state.fields.length || cols.some((c) => !known.has(c));
  if (!differs) return;
  const prior = new Map(state.fields.map((f) => [f.name, f]));
  state.fields = cols.map((c) => prior.get(c) || { name: c, ty: '', checked: false, op: 'contains', value: '' });
  t.columns = cols.map((c) => ({ name: c, ty: '' }));
  state.measured = true;
  renderBuilder();
  renderTableList();
  $('#schema-source').textContent =
    `${state.schema.tables.length} tables · ${t.name} read from the agent`;
}

/* ---------- Alerts ---------- */

function sevClass(s) { return s >= 0.8 ? 'hi' : (s >= 0.5 ? 'md' : 'lo'); }
function when(ms) {
  const d = new Date(ms);
  return isNaN(d) ? '—' : d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

async function loadAlerts() {
  const list = $('#a-list');
  try {
    const p = new URLSearchParams({ limit: '300' });
    const text = $('#a-text').value.trim();
    if (text) p.set('text', text);
    if ($('#a-confirmed').checked) p.set('confirmed_only', 'true');
    state.alerts = await getJSON('/api/alerts?' + p.toString());
    clear(list);
    if (!state.alerts.length) { list.appendChild(el('p', 'muted', 'nothing archived matches')); return; }
    state.alerts.forEach((a) => {
      const row = el('div', 'arow');
      row.dataset.episode = a.episode_id;
      const r1 = el('div', 'r1');
      r1.appendChild(el('span', 'sev ' + sevClass(a.suspicion), a.suspicion.toFixed(2)));
      r1.appendChild(el('span', 'rule', a.rule_id || '(no rule)'));
      r1.appendChild(el('span', 'when', when(a.ts_unix_ms)));
      row.appendChild(r1);
      const sub = [a.agent_name || a.agent_fp.slice(0, 12), a.exe_path || ''].filter(Boolean).join(' · ');
      row.appendChild(el('div', 'sub', sub));
      row.addEventListener('click', () => selectAlert(a.episode_id, row));
      list.appendChild(row);
    });
  } catch (e) { showError(list, e); }
}

async function selectAlert(episode, row) {
  document.querySelectorAll('.arow.sel').forEach((n) => n.classList.remove('sel'));
  if (row) row.classList.add('sel');
  const pane = $('#a-detail');
  try {
    const versions = await getJSON('/api/alerts/' + encodeURIComponent(episode));
    state.selected = versions;
    renderAlertDetail(pane, versions);
  } catch (e) { showError(pane, e); }
}

function dl(parent, pairs) {
  const d = el('dl', 'kv');
  pairs.forEach(([k, v]) => {
    if (v === null || v === undefined || v === '') return;
    d.appendChild(el('dt', null, k));
    d.appendChild(el('dd', null, v));
  });
  parent.appendChild(d);
}

function renderAlertDetail(pane, versions) {
  clear(pane);
  // The newest version is what an operator acts on; the earlier ones
  // are how it got there, and the timeline below keeps them.
  const a = versions[versions.length - 1];

  const head = el('div');
  const h = el('h2');
  h.appendChild(el('span', 'sev ' + sevClass(a.suspicion), a.suspicion.toFixed(2)));
  h.appendChild(document.createTextNode(' '));
  h.appendChild(document.createTextNode(a.rule_id || '(no rule)'));
  h.style.margin = '0 0 4px';
  h.style.fontSize = '15px';
  head.appendChild(h);
  head.appendChild(el('div', 'muted', when(a.ts_unix_ms) + ' · ' + (a.agent_name || a.agent_fp)));
  pane.appendChild(head);

  dl(pane, [
    ['episode', a.episode_id],
    ['exe', a.exe_path],
    ['sha256', a.exe_sha256],
    ['analyser', a.backend],
  ]);

  // What the rule found. Kept apart from what the model said, because
  // one is a measurement and the other is an inference.
  const why = el('div', 'block');
  why.appendChild(el('h3', null, 'what the host saw'));
  why.appendChild(el('div', null, a.rationale || '(no rationale)'));
  pane.appendChild(why);

  if (a.model_explanation) {
    const m = el('div', 'block');
    m.appendChild(el('h3', null, 'what the local model made of it'));
    const box = el('div', 'saidby');
    box.appendChild(el('span', 'who', a.backend || 'model'));
    if (a.context && a.context.disposition) {
      box.appendChild(document.createTextNode(' '));
      box.appendChild(el('span', 'badge', a.context.disposition));
    }
    box.appendChild(document.createTextNode(a.model_explanation));
    m.appendChild(box);
    pane.appendChild(m);
  }

  renderWhisper(pane, a);

  // Context, minus the peer verdicts already drawn above.
  const ctx = Object.entries(a.context).filter(([k]) => !k.startsWith('peer.'));
  if (ctx.length) {
    const c = el('div', 'block');
    c.appendChild(el('h3', null, 'triage context'));
    const d = el('dl', 'kv');
    ctx.forEach(([k, v]) => { d.appendChild(el('dt', null, k)); d.appendChild(el('dd', null, v)); });
    c.appendChild(d);
    pane.appendChild(c);
  }

  if (versions.length > 1) {
    const t = el('div', 'block');
    t.appendChild(el('h3', null, `how this episode developed (${versions.length} writes)`));
    const ul = el('ul', 'timeline');
    versions.forEach((v) => {
      const li = el('li');
      li.appendChild(el('span', 'sev ' + sevClass(v.suspicion), v.suspicion.toFixed(2)));
      li.appendChild(document.createTextNode(' ' + (v.rule_id || '') + ' — ' + when(v.ts_unix_ms)));
      ul.appendChild(li);
    });
    t.appendChild(ul);
    pane.appendChild(t);
  }
}

/* ---------- the whisper round, drawn ----------
 *
 * Hub and spoke, not a force layout: the shape of this question is
 * fixed — one host asked, N peers answered — and a simulation would
 * move it around for no information. The edge tells you the stance,
 * the label tells you the sentence the peer actually sent.
 */
function renderWhisper(pane, a) {
  const asked = a.peers_asked || 0;
  const block = el('div', 'block');
  block.appendChild(el('h3', null, 'what the neighbourhood said'));

  if (!asked && !a.peer_verdicts.length) {
    block.appendChild(el('p', 'muted',
      'No whisper round ran for this alert. That is not the mesh disagreeing — it is the mesh never having been asked.'));
    pane.appendChild(block);
    return;
  }

  const tally = [
    ['same sighting', a.peers_seen, 'seen'],
    ['no record', a.peers_unseen, 'unseen'],
    ['familiar', a.peers_familiar, 'familiar'],
  ].filter(([, n]) => n !== null && n !== undefined);
  const sum = el('div', 'muted');
  sum.textContent = `asked ${asked}` + (tally.length ? ' — ' + tally.map(([l, n]) => `${n} ${l}`).join(', ') : '') +
    (a.confirmed ? ' — quorum reached' : '');
  block.appendChild(sum);

  const W = 520, H = 240, cx = 150, cy = H / 2;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, style: 'height:240px' });

  const peers = a.peer_verdicts;
  const n = Math.max(peers.length, 1);
  peers.forEach((p, i) => {
    // Fan the peers down the right-hand side so long verdicts have
    // room to be read rather than truncated into uselessness.
    const y = n === 1 ? cy : 40 + i * ((H - 80) / (n - 1));
    const x = 330;
    svg.appendChild(svgEl('path', {
      d: `M ${cx + 34} ${cy} C ${cx + 120} ${cy}, ${x - 120} ${y}, ${x - 26} ${y}`,
      class: 'edge ' + p.stance, fill: 'none',
    }));
    const g = svgEl('g', { class: 'node' });
    g.appendChild(svgEl('circle', { cx: x, cy: y, r: 20 }));
    const label = svgEl('text', { x, y: y + 4 });
    label.textContent = p.fp.slice(0, 6);
    g.appendChild(label);
    const verdict = svgEl('text', { x: x + 30, y: y + 4, class: 'edgelabel', 'text-anchor': 'start' });
    verdict.textContent = p.verdict.length > 46 ? p.verdict.slice(0, 45) + '…' : p.verdict;
    g.appendChild(verdict);
    const title = svgEl('title');
    title.textContent = p.fp + ' — ' + p.verdict;
    g.appendChild(title);
    svg.appendChild(g);
  });

  const origin = svgEl('g', { class: 'node origin' });
  origin.appendChild(svgEl('circle', { cx, cy, r: 34 }));
  const ot = svgEl('text', { x: cx, y: cy + 2 });
  ot.textContent = (a.agent_name || a.agent_fp.slice(0, 8));
  origin.appendChild(ot);
  const os = svgEl('text', { x: cx, y: cy + 15, class: 'sub' });
  os.textContent = 'origin';
  origin.appendChild(os);
  svg.appendChild(origin);

  block.appendChild(svg);

  if (!peers.length) {
    block.appendChild(el('p', 'muted',
      `${asked} peer(s) were asked but no per-peer verdict was archived with this alert.`));
  }
  pane.appendChild(block);
}

/* ---------- Hunt ----------
 *
 * A hunt goes to every host at once, so the rendered SQL is shown
 * before anything runs and stays editable — the same bargain the field
 * picker strikes. The server sends templates unrendered for exactly
 * that reason.
 */

function fillHunt(h, values) {
  let sql = h.sql;
  let bad = null;
  h.params.forEach((p) => {
    const raw = (values[p.key] ?? '').trim() === '' ? p.default : values[p.key].trim();
    let filled;
    if (p.kind === 'number') {
      if (!/^-?\d+$/.test(raw)) { bad = { key: p.key, msg: 'needs a whole number' }; filled = raw; }
      else filled = raw;
    } else {
      // Doubling the quote is the SQLite escape. The operator can edit
      // the result anyway; this is about generating valid SQL.
      filled = raw.replace(/'/g, "''");
    }
    sql = sql.split('{' + p.key + '}').join(filled);
  });
  return { sql, bad };
}

function renderHuntDraft(run) {
  const h = state.hunt;
  if (!h) return;
  const { sql, bad } = fillHunt(h, state.huntValues);
  document.querySelectorAll('.param').forEach((n) => n.classList.remove('bad'));
  document.querySelectorAll('.perr').forEach((n) => n.remove());
  if (bad) {
    const wrap = document.querySelector(`.param[data-key="${bad.key}"]`);
    if (wrap) {
      wrap.classList.add('bad');
      wrap.appendChild(el('span', 'perr', bad.msg));
    }
    return;
  }
  state.huntGenerated = sql;
  $('#h-sql').value = sql;
  setHuntDirty(false);
  if (run) runHunt();
}

function setHuntDirty(on) {
  $('#h-dirty').hidden = !on;
  $('#h-rebuild').hidden = !on;
}

function renderHuntList() {
  const pick = $('#h-pick');
  clear(pick);
  const box = $('#h-list');
  clear(box);
  let group = '';
  state.hunts.forEach((h) => {
    if (h.group !== group) {
      group = h.group;
      const og = document.createElement('optgroup');
      og.label = group;
      og.dataset.group = group;
      pick.appendChild(og);
      box.appendChild(el('div', 'hgroup', group));
    }
    const o = el('option', null, h.name);
    o.value = h.id;
    if (state.hunt && state.hunt.id === h.id) o.selected = true;
    pick.lastElementChild.appendChild(o);

    const row = el('div', 'trow' + (state.hunt && state.hunt.id === h.id ? ' sel' : ''));
    row.appendChild(el('span', 'tn', h.name));
    row.title = h.about;
    row.addEventListener('click', () => selectHunt(h));
    box.appendChild(row);
  });
  pick.addEventListener('change', () => {
    const h = state.hunts.find((x) => x.id === pick.value);
    if (h) selectHunt(h);
  });
}

function selectHunt(h) {
  state.hunt = h;
  state.huntValues = {};
  h.params.forEach((p) => { state.huntValues[p.key] = p.default; });
  renderHuntList();
  renderHuntDetail();
  // Rendered, not run: a hunt reaches every host, so it waits for a
  // deliberate press. The one exception is a hunt that takes no
  // parameters and asks nothing of the fleet it would not ask anyway.
  renderHuntDraft(h.params.length === 0);
}

function renderHuntDetail() {
  const b = $('#h-detail');
  clear(b);
  const h = state.hunt;
  if (!h) return;
  b.appendChild(el('h3', null, h.name));
  b.appendChild(el('p', 'about', h.about));

  if (h.params.length) {
    const grid = el('div', 'params');
    h.params.forEach((p) => {
      const wrap = el('div', 'param');
      wrap.dataset.key = p.key;
      wrap.appendChild(el('span', 'plabel', p.label));
      const inp = el('input');
      inp.type = p.kind === 'number' ? 'number' : 'text';
      inp.value = state.huntValues[p.key] ?? p.default;
      inp.placeholder = p.default || '(blank)';
      inp.addEventListener('input', () => {
        state.huntValues[p.key] = inp.value;
        renderHuntDraft(false);
      });
      inp.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') renderHuntDraft(true);
      });
      wrap.appendChild(inp);
      wrap.appendChild(el('span', 'phint', p.hint));
      grid.appendChild(wrap);
    });
    b.appendChild(grid);
  }
  b.appendChild(el('div', 'huntmeta', `reads ${h.table} · bowery hunts --sql ${h.id}`));
}

async function runHunt() {
  const out = $('#h-result');
  try {
    renderTable(out, await postJSON('/api/query', {
      sql: $('#h-sql').value,
      fanout: $('#h-fanout').checked,
    }));
  } catch (e) { showError(out, e); }
}

async function loadHunts() {
  if (state.hunts.length) return;
  try {
    state.hunts = await getJSON('/api/hunts');
    renderHuntList();
  } catch (e) { showError($('#h-list'), e); }
}

/* ---------- Mesh map & topology graph ---------- */

const WORLD_BOUNDS = { minLon: -180, maxLon: 180, minLat: -60, maxLat: 82 };

function stopSim() { if (state.sim) { cancelAnimationFrame(state.sim); state.sim = null; } }

function cleanupMeshInteractions() {
  stopSim();
  if (state.meshPanCleanup) {
    state.meshPanCleanup();
    state.meshPanCleanup = null;
  }
}

function hasValidCoords(n) {
  return typeof n.lat === 'number' && Number.isFinite(n.lat) && n.lat >= -90 && n.lat <= 90 &&
    typeof n.lon === 'number' && Number.isFinite(n.lon) && n.lon >= -180 && n.lon <= 180;
}

function hasDistinctCoords(located) {
  if (located.length < 2) return false;
  const first = located[0];
  return located.slice(1).some((n) => Math.abs(n.lat - first.lat) > 0.2 || Math.abs(n.lon - first.lon) > 0.2);
}

function clampBounds(b) {
  const lonSpan = Math.min(360, Math.max(2, b.maxLon - b.minLon));
  const latSpan = Math.min(160, Math.max(1, b.maxLat - b.minLat));
  let minLon = b.minLon;
  let maxLon = minLon + lonSpan;
  if (minLon < -180) { minLon = -180; maxLon = -180 + lonSpan; }
  if (maxLon > 180) { maxLon = 180; minLon = 180 - lonSpan; }
  let minLat = b.minLat;
  let maxLat = minLat + latSpan;
  if (minLat < -75) { minLat = -75; maxLat = -75 + latSpan; }
  if (maxLat > 85) { maxLat = 85; minLat = 85 - latSpan; }
  return { minLon, maxLon, minLat, maxLat };
}

function computeMapBounds(located, mode, W, H) {
  if (mode === 'custom' && state.meshBounds) return clampBounds(state.meshBounds);
  const eff = mode === 'auto' ? (hasDistinctCoords(located) ? 'fleet' : 'world') : mode;
  if (eff === 'world' || !located.length) return { ...WORLD_BOUNDS };

  let minLat = Infinity, maxLat = -Infinity, minLon = Infinity, maxLon = -Infinity;
  located.forEach((n) => {
    if (n.lat < minLat) minLat = n.lat;
    if (n.lat > maxLat) maxLat = n.lat;
    if (n.lon < minLon) minLon = n.lon;
    if (n.lon > maxLon) maxLon = n.lon;
  });
  const latSpan = Math.max(maxLat - minLat, 1);
  const lonSpan = Math.max(maxLon - minLon, 1);
  const padLat = Math.max(latSpan * 0.25, 10);
  const padLon = Math.max(lonSpan * 0.25, 15);

  let y0 = minLat - padLat, y1 = maxLat + padLat;
  let x0 = minLon - padLon, x1 = maxLon + padLon;
  const targetAspect = Math.max(0.5, (W || 900) / Math.max(H || 420, 1));
  const w = x1 - x0;
  const h = y1 - y0;
  if (w < h * targetAspect) {
    const extra = (h * targetAspect - w) * 0.5;
    x0 -= extra; x1 += extra;
  } else if (h < w / targetAspect) {
    const extra = (w / targetAspect - h) * 0.5;
    y0 -= extra; y1 += extra;
  }
  return clampBounds({ minLon: x0, maxLon: x1, minLat: y0, maxLat: y1 });
}

function zoomMapBy(factor, anchorLon, anchorLat) {
  if (!state.mesh || state.meshView !== 'map') return;
  const cur = state.meshEffectiveBounds || { ...WORLD_BOUNDS };
  const lonSpan = cur.maxLon - cur.minLon;
  const latSpan = cur.maxLat - cur.minLat;
  const newLonSpan = Math.min(360, Math.max(2, lonSpan * factor));
  const ratio = newLonSpan / lonSpan;
  const newLatSpan = Math.min(160, Math.max(1, latSpan * ratio));
  const cx = Number.isFinite(anchorLon) ? anchorLon : (cur.minLon + cur.maxLon) * 0.5;
  const cy = Number.isFinite(anchorLat) ? anchorLat : (cur.minLat + cur.maxLat) * 0.5;
  const fx = (cx - cur.minLon) / lonSpan;
  const fy = (cy - cur.minLat) / latSpan;
  state.meshZoom = 'custom';
  state.meshBounds = clampBounds({
    minLon: cx - fx * newLonSpan,
    maxLon: cx + (1 - fx) * newLonSpan,
    minLat: cy - fy * newLatSpan,
    maxLat: cy + (1 - fy) * newLatSpan,
  });
  renderMesh();
}

function toggleMapZoom() {
  if (!state.mesh) return;
  const located = state.mesh.nodes.filter(hasValidCoords);
  if (state.meshZoom === 'world') {
    state.meshZoom = 'fleet';
  } else if (state.meshZoom === 'fleet') {
    state.meshZoom = 'world';
  } else {
    state.meshZoom = hasDistinctCoords(located) ? 'world' : 'fleet';
  }
  state.meshBounds = null;
  renderMesh();
}

async function loadMesh() {
  const note = $('#mesh-note');
  try {
    const g = await getJSON('/api/mesh');
    state.mesh = g;
    renderMesh();
  } catch (e) { showError(note, e); }
}

function renderMesh() {
  const g = state.mesh;
  const note = $('#mesh-note');
  const mapBtn = $('#mesh-view-map');
  const graphBtn = $('#mesh-view-graph');
  const mapCtl = $('#mesh-map-ctl');
  const unlocBar = $('#mesh-unlocated');
  const svg = $('#mesh-svg');

  const isMap = state.meshView === 'map';
  mapBtn.classList.toggle('active', isMap);
  graphBtn.classList.toggle('active', !isMap);
  mapCtl.hidden = !isMap;
  svg.classList.toggle('map-mode', isMap);

  if (!g) {
    unlocBar.hidden = true;
    return;
  }

  const locatedCount = g.nodes.filter(hasValidCoords).length;
  note.textContent = `${g.nodes.length} node(s) (${locatedCount} located), ${g.edges.length} gossip edge(s)` +
    (g.silent.length ? ` — in the manifest but unseen: ${g.silent.join(', ')}` : '');

  if (isMap) {
    drawWorldMap(g);
  } else {
    unlocBar.hidden = true;
    drawMesh(g);
  }
}

function formatDeg(val, pos, neg) {
  if (val === 0) return '0°';
  return `${Math.abs(val)}°${val > 0 ? pos : neg}`;
}

function clusterNodes(located, proj) {
  const clusters = [];
  located.forEach((n) => {
    const p = proj(n.lon, n.lat);
    let found = null;
    for (const c of clusters) {
      if (Math.hypot(p.x - c.x, p.y - c.y) <= 14) { found = c; break; }
    }
    if (found) {
      found.items.push(n);
      const count = found.items.length;
      found.x = ((found.x * (count - 1)) + p.x) / count;
      found.y = ((found.y * (count - 1)) + p.y) / count;
    } else {
      clusters.push({ x: p.x, y: p.y, items: [n] });
    }
  });
  return clusters;
}

function renderUnlocatedBar(unlocated, edges) {
  const bar = $('#mesh-unlocated');
  clear(bar);
  if (!unlocated.length) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;
  bar.appendChild(el('span', null, `unlocated (${unlocated.length}):`));
  unlocated.forEach((n) => {
    const chip = el('button', 'unlocated-chip' + (state.meshSelected === n.short_fp ? ' sel' : ''),
      n.name || n.short_fp.slice(0, 8));
    chip.type = 'button';
    chip.title = `${n.short_fp} — no coordinates reported`;
    chip.addEventListener('click', () => {
      state.meshSelected = n.short_fp;
      showNodeCard(n, edges);
      renderMesh();
    });
    bar.appendChild(chip);
  });
}

function drawWorldMap(g) {
  cleanupMeshInteractions();
  const svg = $('#mesh-svg');
  clear(svg);
  const wrap = svg.parentElement;
  const W = wrap.clientWidth || 900;
  const H = wrap.clientHeight || 420;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  const located = g.nodes.filter(hasValidCoords);
  const unlocated = g.nodes.filter((n) => !hasValidCoords(n));
  renderUnlocatedBar(unlocated, g.edges);

  const bounds = computeMapBounds(located, state.meshZoom, W, H);
  state.meshEffectiveBounds = bounds;
  const pad = 16;
  const lonSpan = Math.max(bounds.maxLon - bounds.minLon, 1);
  const latSpan = Math.max(bounds.maxLat - bounds.minLat, 1);
  const scale = Math.min((W - 2 * pad) / lonSpan, (H - 2 * pad) / latSpan);
  const ox = (W - lonSpan * scale) * 0.5;
  const oy = (H - latSpan * scale) * 0.5;
  const proj = (lon, lat) => ({
    x: ox + (lon - bounds.minLon) * scale,
    y: oy + (bounds.maxLat - lat) * scale,
  });

  // Layer 1: graticule
  const gratG = svgEl('g');
  svg.appendChild(gratG);
  for (let lon = -180; lon <= 180; lon += 30) {
    if (lon < bounds.minLon || lon > bounds.maxLon) continue;
    const p1 = proj(lon, Math.max(-60, bounds.minLat));
    const p2 = proj(lon, Math.min(82, bounds.maxLat));
    gratG.appendChild(svgEl('line', {
      x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y,
      class: lon === 0 ? 'map-equator' : 'map-graticule',
    }));
    if (lon > -180 && lon < 180 && p1.y > 24 && p1.x > 24 && p1.x < W - 24) {
      const lbl = svgEl('text', {
        x: p1.x, y: Math.min(H - 6, p1.y - 4),
        class: 'map-grat-label', 'text-anchor': 'middle',
      });
      lbl.textContent = formatDeg(lon, 'E', 'W');
      gratG.appendChild(lbl);
    }
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    if (lat < bounds.minLat || lat > bounds.maxLat) continue;
    const p1 = proj(Math.max(-180, bounds.minLon), lat);
    const p2 = proj(Math.min(180, bounds.maxLon), lat);
    gratG.appendChild(svgEl('line', {
      x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y,
      class: lat === 0 ? 'map-equator' : 'map-graticule',
    }));
    if (p1.y > 14 && p1.y < H - 14) {
      const lbl = svgEl('text', {
        x: Math.max(8, p1.x + 4), y: p1.y - 3,
        class: 'map-grat-label',
      });
      lbl.textContent = formatDeg(lat, 'N', 'S');
      gratG.appendChild(lbl);
    }
  }

  // Layer 2: offline vector landmasses
  const landPath = window.WORLD_LAND_PATH || '';
  if (landPath) {
    const tx = ox - bounds.minLon * scale;
    const ty = oy + bounds.maxLat * scale;
    const landG = svgEl('g', { transform: `translate(${tx},${ty}) scale(${scale})` });
    landG.appendChild(svgEl('path', { d: landPath, class: 'map-land' }));
    svg.appendChild(landG);
  }

  // Compute display positions (spreading co-located clusters)
  const displayPos = new Map();
  const tetherG = svgEl('g');
  const clusters = clusterNodes(located, proj);
  clusters.forEach((c) => {
    if (c.items.length === 1) {
      displayPos.set(c.items[0].short_fp, { x: c.x, y: c.y });
    } else {
      const r = Math.max(16, 10 + c.items.length * 2.5);
      tetherG.appendChild(svgEl('circle', { cx: c.x, cy: c.y, r: 2.5, class: 'map-anchor' }));
      c.items.forEach((n, i) => {
        const ang = (i / c.items.length) * Math.PI * 2 - Math.PI / 2;
        const dx = c.x + Math.cos(ang) * r;
        const dy = c.y + Math.sin(ang) * r;
        displayPos.set(n.short_fp, { x: dx, y: dy });
        tetherG.appendChild(svgEl('line', {
          x1: c.x, y1: c.y, x2: dx, y2: dy, class: 'map-tether',
        }));
      });
    }
  });

  // Layer 3: gossip arcs
  const byFp = new Map(located.map((n) => [n.short_fp, n]));
  const namesByFp = new Map(g.nodes.map((n) => [n.short_fp, n.name || n.short_fp.slice(0, 8)]));
  const edgeG = svgEl('g');
  svg.appendChild(edgeG);
  g.edges.forEach((e) => {
    if (e.from === e.to) return;
    const a = byFp.get(e.from);
    const b = byFp.get(e.to);
    if (!a || !b) return;
    const p1 = displayPos.get(e.from);
    const p2 = displayPos.get(e.to);
    if (!p1 || !p2) return;
    const dx = p2.x - p1.x;
    const dy = p2.y - p1.y;
    const dist = Math.hypot(dx, dy);
    if (dist < 1) return;
    const bend = Math.abs(b.lon - a.lon) > 180
      ? Math.min(12, dist * 0.04)
      : Math.min(48, dist * 0.16);
    const nx = -dy / dist;
    const ny = dx / dist;
    const mx = (p1.x + p2.x) * 0.5 + nx * bend;
    const my = (p1.y + p2.y) * 0.5 + ny * bend;
    const hi = state.meshSelected && (e.from === state.meshSelected || e.to === state.meshSelected);
    const cls = 'edge map-arc' + (e.pinned ? ' pinned' : '') + (hi ? ' hi' : '');
    const arc = svgEl('path', {
      d: `M ${p1.x} ${p1.y} Q ${mx} ${my} ${p2.x} ${p2.y}`,
      class: cls,
    });
    const title = svgEl('title');
    title.textContent = `${namesByFp.get(e.from) || e.from} sees ${namesByFp.get(e.to) || e.to}` +
      (e.grant_state ? ` (${e.grant_state})` : '');
    arc.appendChild(title);
    edgeG.appendChild(arc);
  });

  svg.appendChild(tetherG);

  // Layer 4: node pins (peers, then relay, then selected on top)
  const nodeG = svgEl('g');
  svg.appendChild(nodeG);
  const drawOrder = [
    ...located.filter((n) => !n.is_relay && n.short_fp !== state.meshSelected),
    ...located.filter((n) => n.is_relay && n.short_fp !== state.meshSelected),
    ...located.filter((n) => n.short_fp === state.meshSelected),
  ];
  drawOrder.forEach((n) => {
    const p = displayPos.get(n.short_fp);
    if (!p) return;
    const isSel = n.short_fp === state.meshSelected;
    const cls = 'node' + (n.reporting ? ' reporting' : '') + (n.is_relay ? ' relay' : '') + (isSel ? ' selected' : '');
    const grp = svgEl('g', { class: cls, transform: `translate(${p.x},${p.y})` });
    if (n.is_relay) {
      grp.appendChild(svgEl('polygon', { points: '0,-9 9,0 0,9 -9,0' }));
    } else {
      grp.appendChild(svgEl('circle', { r: n.reporting ? 6.5 : 5 }));
    }
    const label = svgEl('text', { y: n.is_relay ? 22 : 19, class: 'map-label' });
    label.textContent = n.name || n.short_fp.slice(0, 8);
    grp.appendChild(label);
    const title = svgEl('title');
    const locParts = [
      n.name || n.short_fp,
      n.platform || '',
      n.location_label ? `${n.location_label}${n.location_source ? ' (' + n.location_source + ')' : ''}` : '',
      `${n.lat.toFixed(2)}, ${n.lon.toFixed(2)}`,
    ].filter(Boolean);
    title.textContent = locParts.join(' · ');
    grp.appendChild(title);
    grp.addEventListener('click', (ev) => {
      ev.stopPropagation();
      state.meshSelected = n.short_fp;
      showNodeCard(n, g.edges);
      renderMesh();
    });
    nodeG.appendChild(grp);
  });

  // Wheel zoom around cursor
  const onWheel = (ev) => {
    ev.preventDefault();
    const r = svg.getBoundingClientRect();
    const sx = ((ev.clientX - r.left) / Math.max(r.width, 1)) * W;
    const sy = ((ev.clientY - r.top) / Math.max(r.height, 1)) * H;
    const anchorLon = bounds.minLon + (sx - ox) / scale;
    const anchorLat = bounds.maxLat - (sy - oy) / scale;
    const factor = ev.deltaY < 0 ? 0.8 : 1.25;
    zoomMapBy(factor, anchorLon, anchorLat);
  };

  // Drag pan on background; plain click clears selection
  const onPointerDown = (ev) => {
    if (ev.button !== 0) return;
    if (ev.target.closest && ev.target.closest('.node')) return;
    const startX = ev.clientX;
    const startY = ev.clientY;
    const startBounds = { ...bounds };
    let moved = false;
    svg.classList.add('panning');

    const onMove = (m) => {
      const dxPx = m.clientX - startX;
      const dyPx = m.clientY - startY;
      if (Math.abs(dxPx) > 3 || Math.abs(dyPx) > 3) moved = true;
      if (!moved) return;
      const r = svg.getBoundingClientRect();
      const dLon = (dxPx / Math.max(r.width, 1)) * (W / scale);
      const dLat = (dyPx / Math.max(r.height, 1)) * (H / scale);
      state.meshZoom = 'custom';
      state.meshBounds = clampBounds({
        minLon: startBounds.minLon - dLon,
        maxLon: startBounds.maxLon - dLon,
        minLat: startBounds.minLat + dLat,
        maxLat: startBounds.maxLat + dLat,
      });
      renderMesh();
    };
    const onUp = () => {
      svg.classList.remove('panning');
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      if (!moved && state.meshSelected) {
        state.meshSelected = null;
        $('#mesh-card').classList.remove('show');
        renderMesh();
      }
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  svg.addEventListener('wheel', onWheel, { passive: false });
  svg.addEventListener('pointerdown', onPointerDown);
  state.meshPanCleanup = () => {
    svg.removeEventListener('wheel', onWheel);
    svg.removeEventListener('pointerdown', onPointerDown);
    svg.classList.remove('panning');
  };
}

function drawMesh(g) {
  cleanupMeshInteractions();
  const svg = $('#mesh-svg');
  clear(svg);
  const wrap = svg.parentElement;
  const W = wrap.clientWidth || 900, H = wrap.clientHeight || 420;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  const nodes = g.nodes.map((n, i) => ({
    ...n,
    x: W / 2 + Math.cos((i / Math.max(g.nodes.length, 1)) * 6.283) * 140,
    y: H / 2 + Math.sin((i / Math.max(g.nodes.length, 1)) * 6.283) * 140,
    vx: 0, vy: 0,
  }));
  const byFp = new Map(nodes.map((n) => [n.short_fp, n]));
  const edges = g.edges.filter((e) => byFp.has(e.from) && byFp.has(e.to));

  const eg = svgEl('g');
  const ng = svgEl('g');
  svg.appendChild(eg);
  svg.appendChild(ng);

  const lines = edges.map((e) => {
    const l = svgEl('line', { class: 'edge' + (e.pinned ? ' pinned' : '') });
    const title = svgEl('title');
    title.textContent = `${e.from} sees ${e.to}` + (e.grant_state ? ` (${e.grant_state})` : '');
    l.appendChild(title);
    eg.appendChild(l);
    return { l, a: byFp.get(e.from), b: byFp.get(e.to) };
  });

  const gs = nodes.map((n) => {
    const cls = 'node' + (n.reporting ? ' reporting' : '') + (n.is_relay ? ' relay' : '') +
      (n.short_fp === state.meshSelected ? ' selected' : '');
    const grp = svgEl('g', { class: cls });
    grp.appendChild(svgEl('circle', { r: n.reporting ? 26 : 20 }));
    const t = svgEl('text', { y: 4 });
    t.textContent = n.name || n.short_fp.slice(0, 8);
    grp.appendChild(t);
    const s = svgEl('text', { y: 17, class: 'sub' });
    s.textContent = n.platform || (n.reporting ? 'answering' : 'named only');
    grp.appendChild(s);
    grp.addEventListener('click', () => {
      state.meshSelected = n.short_fp;
      showNodeCard(n, edges);
    });
    // Dragging: an operator untangling a cluster is the whole reason
    // this is a live simulation rather than a static picture.
    grp.addEventListener('pointerdown', (ev) => {
      n.pinnedByUser = true;
      const move = (m) => {
        const r = svg.getBoundingClientRect();
        n.x = ((m.clientX - r.left) / r.width) * W;
        n.y = ((m.clientY - r.top) / r.height) * H;
      };
      const up = () => {
        n.pinnedByUser = false;
        window.removeEventListener('pointermove', move);
        window.removeEventListener('pointerup', up);
      };
      window.addEventListener('pointermove', move);
      window.addEventListener('pointerup', up);
      ev.preventDefault();
    });
    ng.appendChild(grp);
    return { grp, n };
  });

  function tick() {
    // Repulsion, springs, and a pull to centre. Small and explicit
    // beats a library we would have to fetch from someone else's CDN.
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d2 = dx * dx + dy * dy || 0.01;
        const f = 14000 / d2;
        const d = Math.sqrt(d2);
        const ux = dx / d, uy = dy / d;
        a.vx -= ux * f; a.vy -= uy * f;
        b.vx += ux * f; b.vy += uy * f;
      }
    }
    lines.forEach(({ a, b }) => {
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const f = (d - 190) * 0.012;
      const ux = dx / d, uy = dy / d;
      a.vx += ux * f; a.vy += uy * f;
      b.vx -= ux * f; b.vy -= uy * f;
    });
    nodes.forEach((n) => {
      n.vx += (W / 2 - n.x) * 0.0016;
      n.vy += (H / 2 - n.y) * 0.0016;
      if (!n.pinnedByUser) {
        n.vx *= 0.82; n.vy *= 0.82;
        n.x += n.vx; n.y += n.vy;
      } else { n.vx = 0; n.vy = 0; }
      n.x = Math.max(40, Math.min(W - 40, n.x));
      n.y = Math.max(36, Math.min(H - 36, n.y));
    });
    lines.forEach(({ l, a, b }) => {
      l.setAttribute('x1', a.x); l.setAttribute('y1', a.y);
      l.setAttribute('x2', b.x); l.setAttribute('y2', b.y);
    });
    gs.forEach(({ grp, n }) => grp.setAttribute('transform', `translate(${n.x},${n.y})`));
    state.sim = requestAnimationFrame(tick);
  }
  tick();
}

function showNodeCard(n, edges) {
  const card = $('#mesh-card');
  clear(card);
  card.classList.add('show');
  card.appendChild(el('h4', null, n.name || n.short_fp));
  const seenBy = edges.filter((e) => e.to === n.short_fp).length;
  const sees = edges.filter((e) => e.from === n.short_fp).length;
  const locText = n.location_label
    ? (n.location_source ? `${n.location_label} (${n.location_source})` : n.location_label)
    : (hasValidCoords(n) ? 'located' : 'unlocated');
  const coords = hasValidCoords(n) ? `${n.lat.toFixed(2)}, ${n.lon.toFixed(2)}` : null;
  dl(card, [
    ['fingerprint', n.short_fp],
    ['platform', n.platform],
    ['version', n.version],
    ['role', n.is_relay ? 'connected relay' : null],
    ['status', n.reporting ? 'answered for itself' : 'named by gossip only'],
    ['location', locText],
    ['coords', coords],
    ['sees', String(sees)],
    ['seen by', String(seenBy)],
  ]);
  const close = el('button', 'ghost', 'close');
  close.addEventListener('click', () => {
    state.meshSelected = null;
    card.classList.remove('show');
    if (state.pane === 'mesh' && state.mesh) renderMesh();
  });
  card.appendChild(close);
}

/* ---------- Chat (Qwen3.5) ---------- */

const CHAT_STARTERS = [
  'list every sshd process and its parent pid',
  'which binaries did we observe in the last hour?',
  'which processes are listening on tcp ports below 1024?',
  'list running Windows services',
];

function stripFenceLang(chunk) {
  const nl = chunk.indexOf('\n');
  if (nl >= 0) {
    const first = chunk.slice(0, nl).trim();
    if (/^[A-Za-z0-9_+-]{1,20}$/.test(first)) return chunk.slice(nl + 1).trim();
  }
  return chunk.replace(/^(sql|SQL)\s*/, '').trim();
}

function renderSqlBox(turn, sql) {
  const box = el('div', 'chat-sql-box');
  box.appendChild(el('pre', 'chat-sql', sql));

  const actions = el('div', 'chat-sql-actions');
  const resDiv = el('div', 'chat-sql-result');

  const runSql = async (fanout) => {
    turn.error = null;
    turn.result = null;
    clear(resDiv);
    resDiv.appendChild(el('p', 'muted', 'running…'));
    try {
      const t = await postJSON('/api/query', { sql, fanout });
      turn.result = t;
      renderTable(resDiv, t);
    } catch (e) {
      turn.error = String(e.message || e);
      showError(resDiv, e);
    }
  };

  const runBtn = el('button', 'primary', 'run');
  runBtn.type = 'button';
  runBtn.addEventListener('click', () => runSql($('#c-fanout').checked));
  actions.appendChild(runBtn);

  const fleetBtn = el('button', 'ghost', 'run on fleet');
  fleetBtn.type = 'button';
  fleetBtn.addEventListener('click', () => runSql(true));
  actions.appendChild(fleetBtn);

  const openBtn = el('button', 'ghost', 'open in Query');
  openBtn.type = 'button';
  openBtn.addEventListener('click', () => {
    $('#q-sql').value = sql;
    $('#q-fanout').checked = $('#c-fanout').checked;
    setDirty(true);
    switchPane('query');
  });
  actions.appendChild(openBtn);

  const copyBtn = el('button', 'ghost', 'copy');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => {
    const done = () => {
      copyBtn.textContent = 'copied';
      setTimeout(() => { copyBtn.textContent = 'copy'; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(sql).then(done).catch(() => {});
    }
  });
  actions.appendChild(copyBtn);

  box.appendChild(actions);
  if (turn.result) renderTable(resDiv, turn.result);
  else if (turn.error) showError(resDiv, new Error(turn.error));
  box.appendChild(resDiv);
  return box;
}

function renderAssistantContent(container, turn) {
  const parts = String(turn.content || '').split('```');
  let attachedActions = false;
  parts.forEach((part, idx) => {
    if (idx % 2 === 0) {
      const text = part.trim();
      if (text) container.appendChild(el('div', 'cmsg-body', text));
    } else if (idx < parts.length - 1) {
      const code = stripFenceLang(part);
      if (!code) return;
      if (!attachedActions && turn.draft_sql) {
        attachedActions = true;
        container.appendChild(renderSqlBox(turn, turn.draft_sql));
      } else {
        const box = el('div', 'chat-sql-box');
        box.appendChild(el('pre', 'chat-sql', code));
        container.appendChild(box);
      }
    } else {
      const tail = part.trim();
      if (tail) container.appendChild(el('div', 'cmsg-body', '```' + tail));
    }
  });
  if (!attachedActions && turn.draft_sql) {
    container.appendChild(renderSqlBox(turn, turn.draft_sql));
  }
}

function renderChat() {
  const log = $('#c-log');
  if (!log) return;
  clear(log);
  $('#c-send').disabled = state.chatBusy;

  if (!state.chatTurns.length) {
    const empty = el('div', 'chat-empty');
    const p1 = el('p');
    p1.appendChild(el('strong', null, 'Ask about your fleet in plain English. '));
    p1.appendChild(document.createTextNode(
      'Responses are grounded in the same read-only SQL schema as bowery-console. ' +
      'When the model proposes a SQL query, run it inline, fan it out to every peer, or open it in the Query pane.'
    ));
    empty.appendChild(p1);
    const chips = el('div', 'chips');
    CHAT_STARTERS.forEach((q) => {
      const c = el('button', 'chip', q);
      c.type = 'button';
      c.addEventListener('click', () => sendChat(q));
      chips.appendChild(c);
    });
    empty.appendChild(chips);
    log.appendChild(empty);
    return;
  }

  state.chatTurns.forEach((turn) => {
    const card = el('div', 'cmsg ' + turn.role);
    const roleLabel = turn.role === 'user'
      ? 'you'
      : (turn.role === 'assistant'
        ? (turn.backend || (state.chatInfo && state.chatInfo.chat_backend) || 'assistant')
        : turn.role);
    card.appendChild(el('div', 'cmsg-role', roleLabel));
    if (turn.role === 'assistant') {
      renderAssistantContent(card, turn);
    } else {
      card.appendChild(el('div', 'cmsg-body', turn.content));
    }
    log.appendChild(card);
  });
  log.scrollTop = log.scrollHeight;
}

async function sendChat(optionalText) {
  if (state.chatBusy) return;
  const input = $('#c-input');
  const text = (optionalText !== undefined ? optionalText : input.value).trim();
  if (!text) return;

  state.chatTurns.push({ role: 'user', content: text });
  const history = state.chatTurns
    .filter((t) => t.role === 'user' || t.role === 'assistant')
    .map(({ role, content }) => ({ role, content }));
  state.chatTurns.push({ role: 'pending', content: 'thinking…' });
  state.chatBusy = true;
  if (optionalText === undefined) input.value = '';
  renderChat();

  try {
    const res = await postJSON('/api/chat', {
      messages: history,
      fanout: $('#c-fanout').checked,
    });
    state.chatTurns[state.chatTurns.length - 1] = {
      role: 'assistant',
      content: res.reply,
      draft_sql: res.draft_sql || null,
      backend: res.backend,
      result: null,
      error: null,
    };
  } catch (e) {
    state.chatTurns[state.chatTurns.length - 1] = {
      role: 'error',
      content: String(e.message || e),
    };
  } finally {
    state.chatBusy = false;
    renderChat();
  }
}

/* ---------- Help ---------- */

function buildHelp() {
  const b = $('#help-body');
  const add = (tag, cls, text) => b.appendChild(el(tag, cls, text));
  add('p', null, 'The same panes as bowery-console, over the same data: live tables come from the relay agent through the whisper transport, and alerts come from the operator-side archive.');
  add('h3', null, 'keys');
  const ul = el('ul');
  [
    ['1 … 9', 'switch pane'],
    ['r', 'refresh the active pane'],
    ['z', 'toggle world/fleet zoom on the Mesh map'],
    ['ctrl/⌘ + enter', 'run the query'],
  ]
    .forEach(([k, v]) => ul.appendChild(el('li', null, `${k} — ${v}`)));
  b.appendChild(ul);
  add('h3', null, 'where the numbers come from');
  const ul2 = el('ul');
  [
    'Alerts, and every per-peer whisper verdict, come from ~/.bowery/alerts.db — the agent\'s own bowery_alerts table does not carry an alert\'s context.',
    'The mesh graph is a fan-out: every agent\'s own view of its neighbours, not one host\'s opinion of the fleet.',
    'A node drawn hollow was named by somebody else\'s gossip and did not answer for itself.',
    'The table browser reads its column lists from the agent, not from the compiled-in catalogue — the two have disagreed before. The header says which source was used.',
    'The field picker writes a draft and then leaves the text alone. Edit it freely; the "hand-edited" badge means the text and the fields have diverged, and nothing is overwritten until you touch a field or press rebuild.',
  ].forEach((t) => ul2.appendChild(el('li', null, t)));
  b.appendChild(ul2);
  add('h3', null, 'this listener is unauthenticated');
  add('p', 'muted', 'Anything that can reach this port holds the operator\'s authority. It binds to loopback unless told otherwise; reach it remotely with an SSH tunnel rather than by binding wider.');
}

/* ---------- pane wiring ---------- */

const LOADERS = {
  query: loadSchema,
  alerts: loadAlerts,
  hunt: loadHunts,
  mesh: loadMesh,
  audit: () => loadTable($('#audit-result'), 'bowery_audit'),
  peers: async () => {
    const man = $('#peers-manifest');
    try {
      const list = await getJSON('/api/peers');
      renderTable(man, {
        columns: ['name', 'fingerprint', 'addr'],
        agents: list.map(() => ''),
        agent_names: list.map(() => ''),
        rows: list.map((p) => [p.name, p.fp, p.addr]),
      });
    } catch (e) { showError(man, e); }
    loadTable($('#peers-mesh'), 'bowery_mesh_peers');
  },
  silences: () => loadTable($('#silences-result'), 'bowery_silences'),
  doctor: () => {
    loadTable($('#doctor-probes'), 'bowery_probe_status');
    loadTable($('#doctor-detections'), 'bowery_detections');
  },
  chat: () => {
    renderChat();
    const inp = $('#c-input');
    if (inp) inp.focus();
  },
  help: () => {},
};

function switchPane(name) {
  if (!LOADERS[name]) return;
  if (state.pane === 'mesh' && name !== 'mesh') cleanupMeshInteractions();
  state.pane = name;
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.pane === name));
  document.querySelectorAll('.pane').forEach((p) => p.classList.toggle('active', p.id === 'pane-' + name));
  LOADERS[name]();
}

function init() {
  buildHelp();
  document.querySelectorAll('.tab').forEach((t) =>
    t.addEventListener('click', () => switchPane(t.dataset.pane)));
  $('#q-run').addEventListener('click', runQuery);
  $('#a-run').addEventListener('click', loadAlerts);
  $('#a-text').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadAlerts(); });
  $('#m-run').addEventListener('click', loadMesh);
  $('#c-send').addEventListener('click', () => sendChat());
  $('#c-clear').addEventListener('click', () => {
    if (state.chatBusy) return;
    state.chatTurns = [];
    renderChat();
  });
  $('#c-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (!e.shiftKey || e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      sendChat();
    }
  });
  $('#mesh-view-map').addEventListener('click', () => { state.meshView = 'map'; renderMesh(); });
  $('#mesh-view-graph').addEventListener('click', () => { state.meshView = 'graph'; renderMesh(); });
  $('#mesh-zoom-fleet').addEventListener('click', () => { state.meshZoom = 'fleet'; state.meshBounds = null; renderMesh(); });
  $('#mesh-zoom-world').addEventListener('click', () => { state.meshZoom = 'world'; state.meshBounds = null; renderMesh(); });
  $('#mesh-zoom-in').addEventListener('click', () => zoomMapBy(0.75));
  $('#mesh-zoom-out').addEventListener('click', () => zoomMapBy(1.33));
  $('#h-run').addEventListener('click', runHunt);
  $('#h-rebuild').addEventListener('click', () => renderHuntDraft(false));
  $('#h-sql').addEventListener('input', () => {
    setHuntDirty($('#h-sql').value !== state.huntGenerated);
  });
  $('#h-sql').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runHunt(); }
  });
  $('#refresh').addEventListener('click', () => LOADERS[state.pane]());
  $('#q-sql').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runQuery(); }
  });
  // Typing marks the text as diverged from the fields rather than
  // having the builder silently win the next time anything is clicked.
  $('#q-sql').addEventListener('input', () => {
    setDirty($('#q-sql').value !== state.generated);
  });
  $('#q-rebuild').addEventListener('click', () => applyDraft(false));
  $('#t-search').addEventListener('input', renderTableList);

  const order = ['query', 'alerts', 'hunt', 'mesh', 'audit', 'peers', 'silences', 'doctor', 'chat', 'help'];
  window.addEventListener('keydown', (e) => {
    const typing = /^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName);
    if (typing) return;
    if (e.key >= '1' && e.key <= '9') switchPane(order[Number(e.key) - 1]);
    if (e.key === 'r') LOADERS[state.pane]();
    if (e.key === 'z' && state.pane === 'mesh' && state.meshView === 'map') toggleMapZoom();
  });
  window.addEventListener('resize', () => { if (state.pane === 'mesh' && state.mesh) renderMesh(); });

  renderChat();
  loadSchema();
  getJSON('/api/health').then((h) => {
    state.chatInfo = h;
    $('#relay-info').textContent = `relay ${h.relay_addr} · ${h.relay_fp.slice(0, 12)} · ${h.version}`;
    const badge = $('#c-backend');
    if (badge) {
      badge.textContent = h.chat_is_mock ? 'mock' : h.chat_backend;
      badge.classList.toggle('live', !h.chat_is_mock);
      badge.title = h.chat_summary || '';
    }
    const mockNote = $('#c-mock-note');
    if (mockNote) {
      mockNote.hidden = !h.chat_is_mock;
      mockNote.textContent = h.chat_is_mock ? (h.chat_summary || '') : '';
    }
    if (h.default_fanout) {
      $('#q-fanout').checked = true;
      $('#c-fanout').checked = true;
    }
    setStatus('ok', 'connected');
  }).catch(() => setStatus('err', 'no relay'));

  runQuery();
}

document.addEventListener('DOMContentLoaded', init);
