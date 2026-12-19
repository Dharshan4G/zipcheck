// Popup (and full-tab view) for Zip Checker. All text from scans is set with textContent, never as HTML.

import { baseName } from './lib/rules.js';

const $ = (sel) => document.querySelector(sel);
const send = (msg) => chrome.runtime.sendMessage(msg);

const LABELS = { malicious: 'Malicious', suspicious: 'Suspicious', clean: 'Clean' };
const ADVICE = {
  malicious: 'Do not open it. Quarantine or delete it.',
  suspicious: 'Open it only if you trust the sender and expected this content.',
  clean: 'None of the checks fired. Lower risk, not a guarantee.',
};
const SHOWN_FINDINGS = 4;

let hostStatus = null;
let expanded = new Set();
let focusId = null;

if (new URLSearchParams(location.search).get('view') === 'tab') document.body.classList.add('tab');
if (location.hash.length > 1) { focusId = Number(location.hash.slice(1)); expanded.add(focusId); }

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

function human(n) {
  if (n == null || n < 0) return '';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${i ? n.toFixed(1) : n} ${u[i]}`;
}

function ago(t) {
  const s = Math.round((Date.now() - t) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(t).toLocaleDateString();
}

function host(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

// ------------------------------------------------------------ host status
function renderHost() {
  const p = $('#host-status');
  p.replaceChildren();
  const s = hostStatus;
  p.className = 'host';
  if (!s) { p.append(el('span', { class: 'dot' }), 'Checking helper…'); return; }
  if (s.ok) {
    p.classList.add('ok');
    p.append(el('span', { class: 'dot' }), `Helper connected · engine ${s.engine}`);
  } else {
    p.classList.add('bad');
    p.append(el('span', { class: 'dot' }), s.missing ? 'Helper not installed · name checks only' : 'Helper not responding');
  }
  $('#setup-banner').hidden = !(s && !s.ok);
}

// ------------------------------------------------------------ cards
function actionButton(label, cls, onClick, title) {
  const b = el('button', { class: `btn ${cls || ''}`, text: label });
  if (title) b.title = title;
  b.addEventListener('click', async () => {
    b.disabled = true;
    try { await onClick(b); } finally { if (b.isConnected) b.disabled = false; }
  });
  return b;
}

// A delete button that needs a second click, instead of a browser dialog.
function deleteButton(rec, setNote) {
  const b = el('button', { class: 'btn ghost', text: 'Delete' });
  let armed = false;
  let timer;
  b.addEventListener('click', async () => {
    if (!armed) {
      armed = true;
      b.textContent = 'Click again to delete';
      b.classList.add('confirm');
      timer = setTimeout(() => { armed = false; b.textContent = 'Delete'; b.classList.remove('confirm'); }, 4000);
      return;
    }
    clearTimeout(timer);
    b.disabled = true;
    const r = await send({ type: 'delete', downloadId: rec.downloadId });
    if (!r.ok) { setNote(`Could not delete: ${r.error}`, true); b.disabled = false; }
  });
  return b;
}

function renderCard(rec) {
  const node = $('#tpl-card').content.firstElementChild.cloneNode(true);
  const unchecked = rec.status === 'nohost' && rec.verdict === 'clean';
  const verdict = rec.status === 'scanning' ? 'scanning' : rec.status === 'error' || unchecked ? 'error' : rec.verdict;
  node.classList.add(verdict);
  node.dataset.id = rec.downloadId;
  if (rec.downloadId === focusId) node.classList.add('focus');

  const pill = node.querySelector('.pill');
  pill.classList.add(verdict);
  pill.textContent = rec.status === 'scanning' ? 'Checking' : rec.status === 'error' ? "Can't check" : unchecked ? 'Not checked' : LABELS[rec.verdict] || rec.verdict;

  node.querySelector('.name').textContent = rec.name || baseName(rec.path || '');
  const meta = [human(rec.size), host(rec.url), rec.time ? ago(rec.time) : ''].filter(Boolean).join(' · ');
  node.querySelector('.meta').textContent = meta;

  const noteEl = node.querySelector('.note');
  const setNote = (text, warn) => { noteEl.textContent = text; noteEl.classList.toggle('warn', !!warn); };
  if (rec.quarantined) setNote(`Quarantined to ${rec.quarantined}`);
  else if (rec.deleted) setNote('Deleted');
  else if (rec.status === 'error') setNote(rec.error || 'The check failed', true);
  else if (rec.status === 'nohost') setNote('Only the file name was checked, because the helper is not installed.', true);
  else if (rec.status === 'done' && rec.error && rec.verdict === 'clean') setNote(rec.error, true);
  else if (rec.status === 'done') setNote(ADVICE[rec.verdict] || '');
  if (rec.chromeDanger && !rec.quarantined && !rec.deleted) {
    noteEl.append(el('div', { text: `Chrome also flagged this download (${rec.chromeDanger}).` }));
    noteEl.classList.add('warn');
  }

  // the reasoning comes first: how bad, what it most likely is, and why
  const flagged = rec.status === 'done' && (rec.verdict === 'malicious' || rec.verdict === 'suspicious');
  if (flagged) {
    const counts = {};
    for (const f of rec.findings || []) if (!f.good) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const parts = ['critical', 'high', 'medium'].filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
    const t = el('div', { class: 'threat verdict-why' });
    t.append(el('div', { class: 'threat-type', text: `${LABELS[rec.verdict]}${parts.length ? ` because of ${parts.join(', ')} finding${parts.length > 1 || Object.values(counts).some((n) => n > 1) ? 's' : ''}` : ''}` }));
    if (rec.likelyType) {
      t.append(el('div', { class: 'threat-kind', text: `Likely type: ${rec.likelyType}` }));
      t.append(el('div', { class: 'threat-conf', text: rec.avThreats > 0 ? rec.typeConfidence
        : `Confidence: ${rec.typeConfidence}. Worked out from what the file does, not a confirmed malware name.` }));
      if (rec.typeBasis) t.append(el('div', { class: 'threat-why', text: `Why: ${rec.typeBasis}` }));
    }
    noteEl.before(t);
  } else if (rec.status === 'done' && rec.likelyType) {
    const t = el('div', { class: 'threat' });
    t.append(el('div', { class: 'threat-type', text: `Likely type: ${rec.likelyType}` }));
    t.append(el('div', { class: 'threat-conf', text: rec.avThreats > 0 ? rec.typeConfidence
      : `Confidence: ${rec.typeConfidence}. Worked out from what the file does, not a confirmed malware name.` }));
    if (rec.typeBasis) t.append(el('div', { class: 'threat-why', text: `Why: ${rec.typeBasis}` }));
    noteEl.after(t);
  }

  // findings
  const list = node.querySelector('.findings');
  // good signs ("signed by a trusted publisher") always show; other plain facts only for single files
  // worst first; on a flagged file the good signs go last, so they never sit above a warning
  const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const findings = (rec.findings || [])
    .filter((f) => f.good || rec.verdict !== 'clean' || f.severity !== 'info' || rec.engine === 'file')
    .map((f, i) => ({ f, i }))
    .sort((a, b) => (flagged ? (a.f.good ? 1 : 0) - (b.f.good ? 1 : 0) : 0) || (RANK[b.f.severity] || 0) - (RANK[a.f.severity] || 0) || a.i - b.i)
    .map((x) => x.f)
    .filter((f, i, all) => !(flagged && f.good && !expanded.has(rec.downloadId) && i < SHOWN_FINDINGS));
  const open = expanded.has(rec.downloadId);
  const shown = open ? findings : findings.slice(0, SHOWN_FINDINGS);
  for (const f of shown) {
    const msg = el('span', { class: 'msg', text: f.message });
    if (f.entry) msg.append(el('span', { class: 'entry', text: f.entry }));
    // the exact code, line, bytes or functions behind it, and what it would do
    if (f.evidence && !f.good) msg.append(el('code', { class: 'evidence', text: f.evidence }));
    if (f.harm && !f.good && (open || f.severity === 'critical' || f.severity === 'high'))
      msg.append(el('span', { class: 'harm', text: `What it can do: ${f.harm}` }));
    const sev = f.good ? 'good' : f.severity;
    list.append(el('li', { title: `${f.good ? 'good sign' : f.severity} · ${f.check}` }, el('span', { class: `sev ${sev}` }), msg));
  }
  const more = node.querySelector('.more');
  const hiddenCount = Math.max(findings.length, rec.findingsTotal || 0) - shown.length;
  if (hiddenCount > 0 || open) {
    more.hidden = false;
    more.textContent = open ? 'Show less' : `Show all ${Math.max(findings.length, rec.findingsTotal || 0)} findings and details`;
  } else if (rec.status === 'done') {
    more.hidden = false;
    more.textContent = open ? 'Hide details' : 'Details';
  }
  more.addEventListener('click', () => {
    if (expanded.has(rec.downloadId)) expanded.delete(rec.downloadId);
    else expanded.add(rec.downloadId);
    render();
  });

  // details
  if (open) {
    const d = node.querySelector('.details');
    d.hidden = false;
    const row = (k, v) => { if (v != null && v !== '') d.append(el('dt', { text: k }), el('dd', { text: String(v) })); };
    row('File', rec.path);
    row('SHA-256', rec.sha256);
    row('Type', rec.kind);
    if (rec.engine === 'zip') row('Entries', rec.entries);
    row('Risk level', rec.level ? `${rec.level} of 5 (${rec.levelName})` : '');
    row('Score', rec.score);
    if (rec.avThreats > 0) row('Defender', `${rec.avThreats} threat${rec.avThreats > 1 ? 's' : ''}: ${rec.avNames || 'no name given'}`);
    else if (rec.avThreats === 0) row('Defender', 'No threats found');
    else if (rec.avError) row('Defender', `Not run: ${rec.avError}`);
    row('Origin', rec.motw);
    row('Case ID', rec.caseId);
    row('From', rec.url);
    if (rec.referrer) row('Page', rec.referrer);
    if (rec.findingsTotal > findings.length) row('Note', `${rec.findingsTotal - findings.length} more findings are in the full app`);
  }

  // actions
  const acts = node.querySelector('.actions');
  const gone = rec.quarantined || rec.deleted;
  const compact = verdict === 'clean' && rec.status === 'done' && !open;
  if (rec.status !== 'scanning' && !gone && !compact) {
    const flagged = rec.verdict === 'malicious' || rec.verdict === 'suspicious';
    if (rec.sha256 && flagged) {
      acts.append(actionButton('Quarantine', rec.verdict === 'malicious' ? 'danger' : '', async () => {
        const r = await send({ type: 'quarantine', downloadId: rec.downloadId });
        if (!r.ok) setNote(`Could not quarantine: ${r.error}`, true);
      }, 'Move to your zip-quarantine folder, renamed and read-only'));
    }
    if (rec.status === 'done' && hostStatus && hostStatus.appAvailable) {
      acts.append(actionButton('Open in Zip Checker app', '', async () => {
        const r = await send({ type: 'openApp', downloadId: rec.downloadId });
        if (!r.ok) setNote(r.error, true);
      }, 'Shows the full live report. The file itself is not opened, extracted or run.'));
    }
    acts.append(actionButton('Show in folder', 'ghost', () => send({ type: 'show', downloadId: rec.downloadId })));
    acts.append(actionButton('Check again', 'ghost', () => send({ type: 'rescan', downloadId: rec.downloadId })));
    if (rec.sha256) {
      acts.append(actionButton('Copy SHA-256', 'ghost', async (b) => {
        await navigator.clipboard.writeText(rec.sha256);
        b.textContent = 'Copied';
        setTimeout(() => { if (b.isConnected) b.textContent = 'Copy SHA-256'; }, 1500);
      }, 'Search it on virustotal.com'));
    }
    if (flagged) acts.append(deleteButton(rec, setNote));
  }

  node.querySelector('.forget').addEventListener('click', () => send({ type: 'forget', downloadId: rec.downloadId }));
  return node;
}

async function render() {
  const { results = [] } = await chrome.storage.local.get('results');
  const list = $('#list');
  const scrollY = window.scrollY;
  if (!results.length) {
    list.replaceChildren(el('div', { class: 'empty' },
      el('strong', { text: 'No downloads checked yet' }),
      'Zips, programs and other risky files are checked as soon as they finish downloading.'));
    return;
  }
  list.replaceChildren(...results.map(renderCard));
  window.scrollTo(0, scrollY);
  if (focusId != null) {
    const card = list.querySelector(`[data-id="${focusId}"]`);
    if (card) card.scrollIntoView({ block: 'nearest' });
  }
}

// ------------------------------------------------------------ settings
async function initSettings() {
  const { settings = {} } = await chrome.storage.local.get('settings');
  for (const key of ['scanAll', 'notifyClean', 'notifySuspicious']) {
    const box = $(`#set-${key}`);
    box.checked = !!settings[key];
    box.addEventListener('change', () => saveSetting(key, box.checked));
  }
  const size = $('#set-maxSizeMB');
  size.value = settings.maxSizeMB || 500;
  size.addEventListener('change', () => {
    const v = Math.max(1, Math.min(100000, Math.round(Number(size.value) || 500)));
    size.value = v;
    saveSetting('maxSizeMB', v);
  });
  $('#btn-settings').addEventListener('click', () => {
    const s = $('#settings');
    s.hidden = !s.hidden;
    $('#btn-settings').setAttribute('aria-expanded', String(!s.hidden));
  });
  $('#btn-clear').addEventListener('click', () => send({ type: 'clearAll' }));
}

async function saveSetting(key, value) {
  const { settings = {} } = await chrome.storage.local.get('settings');
  await chrome.storage.local.set({ settings: { ...settings, [key]: value } });
}

// ------------------------------------------------------------ earlier downloads
async function renderRecent() {
  const box = $('#recent-list');
  const items = await chrome.downloads.search({ state: 'complete', exists: true, orderBy: ['-startTime'], limit: 15 });
  box.replaceChildren();
  if (!items.length) { box.append(el('div', { class: 'recent-item muted', text: 'No downloads on disk.' })); return; }
  for (const it of items) {
    const btn = actionButton('Check', 'small', async (b) => {
      b.textContent = 'Checking…';
      await send({ type: 'rescan', downloadId: it.id });
      b.textContent = 'Done';
    });
    box.append(el('div', { class: 'recent-item' },
      el('span', { class: 'rname', text: baseName(it.filename), title: it.filename }),
      el('span', { class: 'muted small', text: human(it.fileSize) }),
      btn));
  }
}

$('#btn-recent').addEventListener('click', async () => {
  const box = $('#recent-list');
  box.hidden = !box.hidden;
  $('#btn-recent').setAttribute('aria-expanded', String(!box.hidden));
  if (!box.hidden) await renderRecent();
});

// ------------------------------------------------------------ start
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;
  if (changes.results) render();
  if (changes.hostStatus) { hostStatus = changes.hostStatus.newValue || null; renderHost(); render(); }
});

(async () => {
  const stored = await chrome.storage.local.get(['hostStatus', 'focusId']);
  hostStatus = stored.hostStatus || null;
  if (focusId == null && stored.focusId != null) focusId = stored.focusId;
  if (stored.focusId != null) {
    expanded.add(stored.focusId);
    await chrome.storage.local.remove('focusId');
  }
  renderHost();
  await initSettings();
  await render();
  send({ type: 'markSeen' });
  const s = await send({ type: 'ping' });
  if (s) { hostStatus = s; renderHost(); render(); }
})();
