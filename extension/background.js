// Zip Checker service worker.
// Watches downloads, sends each finished risky file to the local zipcheck native host,
// keeps the results, and shows a badge and a notification. It never opens a downloaded file.

import { baseName, isRisky, nameOnlyFindings, verdictFor } from './lib/rules.js';

const HOST = 'com.zipcheck.host';
const MAX_RESULTS = 100;
const DEFAULT_SETTINGS = { scanAll: true, maxSizeMB: 500, notifyClean: false, notifySuspicious: true };
const FLAGGED = new Set(['suspicious', 'malicious']);

// ------------------------------------------------------------ storage
// Several scans can finish together, so every read-modify-write goes through one queue.
let queue = Promise.resolve();
function locked(fn) {
  const run = queue.then(fn, fn);
  queue = run.catch(() => {});
  return run;
}

async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

async function getResults() {
  const { results } = await chrome.storage.local.get('results');
  return Array.isArray(results) ? results : [];
}

function updateResult(downloadId, patch) {
  return locked(async () => {
    const results = await getResults();
    const i = results.findIndex((r) => r.downloadId === downloadId);
    let rec;
    if (i >= 0) {
      rec = { ...results[i], ...patch };
      results.splice(i, 1);
    } else {
      rec = { downloadId, ...patch };
    }
    results.unshift(rec);
    results.length = Math.min(results.length, MAX_RESULTS);
    await chrome.storage.local.set({ results });
    return rec;
  }).then(async (rec) => {
    await refreshBadge();
    return rec;
  });
}

async function findResult(downloadId) {
  return (await getResults()).find((r) => r.downloadId === downloadId);
}

// ------------------------------------------------------------ native host
async function callHost(msg) {
  try {
    const reply = await chrome.runtime.sendNativeMessage(HOST, msg);
    if (!reply) return { ok: false, error: 'The Zip Checker helper gave no answer', hostMissing: false };
    return reply;
  } catch (e) {
    const text = String((e && e.message) || e);
    const missing = /not found|forbidden|not registered|Specified native messaging host/i.test(text);
    if (missing) await chrome.storage.local.set({ hostStatus: { ok: false, missing: true, error: text, at: Date.now() } });
    return { ok: false, hostMissing: missing, error: missing ? 'The Zip Checker helper is not installed' : `The Zip Checker helper stopped: ${text}` };
  }
}

async function pingHost() {
  const r = await callHost({ cmd: 'ping' });
  const status = r.ok
    ? { ok: true, version: r.host_version, engine: r.engine_version, appAvailable: !!r.app_available, quarantineDir: r.quarantine_dir, at: Date.now() }
    : { ok: false, missing: !!r.hostMissing, error: r.error, at: Date.now() };
  await chrome.storage.local.set({ hostStatus: status });
  return status;
}

// ------------------------------------------------------------ scanning
const inFlight = new Set();

async function shouldCheck(item) {
  if (!item || item.state !== 'complete' || !item.filename) return false;
  const name = baseName(item.filename);
  if (isRisky(name)) return true;
  const s = await getSettings();
  if (!s.scanAll) return false;
  const size = item.fileSize > 0 ? item.fileSize : item.totalBytes;
  return !(size > s.maxSizeMB * 1024 * 1024);
}

async function checkDownload(downloadId, { force = false } = {}) {
  if (inFlight.has(downloadId)) return;
  const [item] = await chrome.downloads.search({ id: downloadId });
  if (!item) return;
  if (!force && !(await shouldCheck(item))) return;
  if (item.exists === false) {
    await updateResult(downloadId, { status: 'error', error: 'The file is no longer on disk', name: baseName(item.filename || ''), path: item.filename, time: Date.now() });
    return;
  }

  inFlight.add(downloadId);
  const base = {
    path: item.filename,
    name: baseName(item.filename),
    url: item.finalUrl || item.url,
    referrer: item.referrer || '',
    chromeDanger: item.danger && item.danger !== 'safe' && item.danger !== 'accepted' ? item.danger : null,
    time: Date.now(),
    seen: false,
    quarantined: null,
    deleted: false,
  };
  await updateResult(downloadId, { ...base, status: 'scanning' });

  let rec;
  try {
    const r = await callHost({ cmd: 'scan', path: item.filename });
    if (r.ok && r.report) {
      const rep = r.report;
      rec = await updateResult(downloadId, {
        ...base,
        status: 'done',
        engine: r.engine,
        verdict: rep.verdict,
        score: rep.score,
        size: rep.size,
        sha256: rep.sha256,
        entries: rep.entries,
        kind: rep.kind || null,
        level: rep.level,
        levelName: rep.level_name,
        caseId: rep.case_id,
        motw: rep.motw,
        avThreats: rep.av_threats,
        avNames: rep.av_names,
        avError: rep.av_error,
        error: rep.error,
        likelyType: rep.likely_type || null,
        typeConfidence: rep.type_confidence || null,
        typeBasis: rep.type_basis || null,
        findings: rep.findings || [],
        findingsTotal: rep.findings_total || 0,
      });
    } else if (r.hostMissing) {
      const findings = nameOnlyFindings(base.name);
      const { verdict, score } = verdictFor(findings);
      rec = await updateResult(downloadId, { ...base, status: 'nohost', verdict, score, findings, findingsTotal: findings.length, size: item.fileSize });
    } else {
      rec = await updateResult(downloadId, { ...base, status: 'error', error: r.error || 'The check failed' });
    }
  } finally {
    inFlight.delete(downloadId);
  }
  await notify(rec);
}

// ------------------------------------------------------------ badge + notifications
async function refreshBadge() {
  const results = await getResults();
  const scanning = results.some((r) => r.status === 'scanning');
  const flagged = results.filter((r) => FLAGGED.has(r.verdict) && !r.seen && !r.quarantined && !r.deleted && r.status !== 'scanning');
  const malicious = flagged.some((r) => r.verdict === 'malicious');
  let text = '';
  let color = '#6b7280';
  if (flagged.length) {
    text = String(flagged.length > 99 ? '99+' : flagged.length);
    color = malicious ? '#d92d20' : '#dc6803';
  } else if (scanning) {
    text = '…';
  }
  await chrome.action.setBadgeText({ text });
  await chrome.action.setBadgeBackgroundColor({ color });
  if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ color: '#ffffff' });
  const title = flagged.length
    ? `Zip Checker: ${flagged.length} risky download${flagged.length > 1 ? 's' : ''}`
    : scanning ? 'Zip Checker: checking a download…' : 'Zip Checker';
  await chrome.action.setTitle({ title });
}

const TITLES = { malicious: 'Dangerous download', suspicious: 'Be careful with this download', clean: 'Download looks clean' };

async function notify(rec) {
  if (!rec) return;
  const s = await getSettings();
  const id = `zc-${rec.downloadId}`;
  let title;
  let message;
  const buttons = [];
  let icon = 'icons/notify-clean.png';

  if (rec.status === 'error') {
    return; // shown in the popup, not worth interrupting for
  }
  if (rec.verdict === 'clean' && !s.notifyClean && rec.status !== 'nohost') return;
  if (rec.verdict === 'suspicious' && !s.notifySuspicious) return;
  if (rec.status === 'nohost' && rec.verdict === 'clean' && !isRisky(rec.name)) return;

  title = `${TITLES[rec.verdict] || 'Download checked'}: ${rec.name}`;
  const top = (rec.findings || []).find((f) => f.severity !== 'info');
  message = top ? top.message : 'None of the checks fired. That lowers the risk but is not a guarantee.';
  if (rec.likelyType) message = `Likely ${rec.likelyType} (${rec.typeConfidence} confidence). ${message}`;
  if (rec.verdict === 'malicious') icon = 'icons/notify-malicious.png';
  else if (rec.verdict === 'suspicious') icon = 'icons/notify-suspicious.png';

  if (rec.status === 'nohost') {
    title = `Only the name was checked: ${rec.name}`;
    message = 'Install the Zip Checker helper to look inside downloads. ' + (top ? top.message : '');
    buttons.push({ title: 'Set up helper' }, { title: 'Details' });
  } else if (FLAGGED.has(rec.verdict)) {
    buttons.push({ title: 'Quarantine' }, { title: 'Details' });
  } else {
    buttons.push({ title: 'Details' });
  }

  try {
    await chrome.notifications.clear(id);
    await chrome.notifications.create(id, {
      type: 'basic',
      iconUrl: icon,
      title: title.slice(0, 120),
      message: message.slice(0, 300),
      contextMessage: 'Zip Checker',
      buttons,
      priority: rec.verdict === 'malicious' ? 2 : 0,
      requireInteraction: rec.verdict === 'malicious',
    });
  } catch (e) {
    console.warn('notification failed', e);
  }
}

async function showDetails(downloadId) {
  if (downloadId != null) await chrome.storage.local.set({ focusId: downloadId });
  try {
    await chrome.action.openPopup();
  } catch {
    const url = chrome.runtime.getURL(`popup.html?view=tab${downloadId != null ? `#${downloadId}` : ''}`);
    await chrome.tabs.create({ url });
  }
}

function idFromNotification(nid) {
  const m = /^zc-(\d+)$/.exec(nid);
  return m ? Number(m[1]) : null;
}

chrome.notifications.onClicked.addListener(async (nid) => {
  const id = idFromNotification(nid);
  if (id == null) return;
  chrome.notifications.clear(nid);
  await showDetails(id);
});

chrome.notifications.onButtonClicked.addListener(async (nid, index) => {
  const id = idFromNotification(nid);
  if (id == null) return;
  const rec = await findResult(id);
  chrome.notifications.clear(nid);
  if (!rec) return;
  const labels = rec.status === 'nohost' ? ['setup', 'details'] : FLAGGED.has(rec.verdict) ? ['quarantine', 'details'] : ['details'];
  const action = labels[index];
  if (action === 'setup') await chrome.tabs.create({ url: chrome.runtime.getURL('setup.html') });
  else if (action === 'details') await showDetails(id);
  else if (action === 'quarantine') {
    const r = await quarantine(id);
    await chrome.notifications.create(`zc-q-${id}`, {
      type: 'basic',
      iconUrl: r.ok ? 'icons/notify-clean.png' : 'icons/notify-suspicious.png',
      title: r.ok ? `Quarantined: ${rec.name}` : `Could not quarantine ${rec.name}`,
      message: r.ok ? `Moved to ${r.dest}` : r.error,
    });
  }
});

// ------------------------------------------------------------ actions
async function quarantine(downloadId) {
  const rec = await findResult(downloadId);
  if (!rec) return { ok: false, error: 'Unknown download' };
  if (rec.quarantined) return { ok: true, dest: rec.quarantined };
  if (!rec.sha256) return { ok: false, error: 'Check the file with the helper first' };
  const r = await callHost({ cmd: 'quarantine', path: rec.path, sha256: rec.sha256 });
  if (!r.ok) return { ok: false, error: r.error };
  await updateResult(downloadId, { quarantined: r.dest, seen: true });
  return { ok: true, dest: r.dest };
}

async function deleteDownload(downloadId) {
  const rec = await findResult(downloadId);
  if (!rec) return { ok: false, error: 'Unknown download' };
  try {
    await chrome.downloads.removeFile(downloadId);
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
  await updateResult(downloadId, { deleted: true, seen: true });
  return { ok: true };
}

async function openInApp(downloadId) {
  const rec = await findResult(downloadId);
  if (!rec) return { ok: false, error: 'Unknown download' };
  return callHost({ cmd: 'open_app', path: rec.path });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  const handlers = {
    ping: () => pingHost(),
    rescan: () => checkDownload(msg.downloadId, { force: true }).then(() => ({ ok: true })),
    quarantine: () => quarantine(msg.downloadId),
    delete: () => deleteDownload(msg.downloadId),
    openApp: () => openInApp(msg.downloadId),
    show: () => chrome.downloads.show(msg.downloadId),
    markSeen: () => locked(async () => {
      const results = (await getResults()).map((r) => (r.status === 'scanning' ? r : { ...r, seen: true }));
      await chrome.storage.local.set({ results });
    }).then(refreshBadge).then(() => ({ ok: true })),
    forget: () => locked(async () => {
      const results = (await getResults()).filter((r) => r.downloadId !== msg.downloadId);
      await chrome.storage.local.set({ results });
    }).then(refreshBadge).then(() => ({ ok: true })),
    clearAll: () => locked(() => chrome.storage.local.set({ results: [] })).then(refreshBadge).then(() => ({ ok: true })),
  };
  const h = handlers[msg && msg.type];
  if (!h) return false;
  Promise.resolve()
    .then(h)
    .then((r) => sendResponse(r || { ok: true }), (e) => sendResponse({ ok: false, error: String((e && e.message) || e) }));
  return true;
});

// ------------------------------------------------------------ download events
chrome.downloads.onChanged.addListener((delta) => {
  if (delta.state && delta.state.current === 'complete') {
    checkDownload(delta.id).catch((e) => console.error('check failed', e));
  }
});

chrome.downloads.onErased.addListener((downloadId) => {
  locked(async () => {
    const results = await getResults();
    const i = results.findIndex((r) => r.downloadId === downloadId && r.status === 'scanning');
    if (i >= 0) {
      results.splice(i, 1);
      await chrome.storage.local.set({ results });
    }
  }).then(refreshBadge);
});

// Scans interrupted by a browser restart are marked so they can be re-run.
async function recoverStale() {
  await locked(async () => {
    const results = (await getResults()).map((r) =>
      r.status === 'scanning' && !inFlight.has(r.downloadId) ? { ...r, status: 'error', error: 'The check was interrupted. Click "Check again".' } : r,
    );
    await chrome.storage.local.set({ results });
  });
  await refreshBadge();
}

chrome.runtime.onInstalled.addListener(async (details) => {
  const { settings } = await chrome.storage.local.get('settings');
  if (!settings) await chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
  await recoverStale();
  const status = await pingHost();
  if (details.reason === 'install' && !status.ok) await chrome.tabs.create({ url: chrome.runtime.getURL('setup.html') });
});

chrome.runtime.onStartup.addListener(async () => {
  await recoverStale();
  await pingHost();
});
