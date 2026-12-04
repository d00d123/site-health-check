// Service worker: collects response headers and third-party requests per tab,
// receives page-scan / library / guard events from content scripts,
// keeps per-site history, shows the block page for impersonation sites, and
// builds the report for the popup and toolbar badge.
import { buildReport } from './lib/scoring.js';
import { registrableDomain, blockReasons, SHORTENERS } from './lib/domain.js';
import { recordVisit, historySummary, isRegression } from './lib/history.js';
import { DEFAULT_SETTINGS, TRUSTED_KEY, PAUSED_KEY, HISTORY_PREFIX } from './lib/settings.js';
import * as features from './features/index.js';

const GRADE_COLORS = { A: '#16a34a', B: '#65a30d', C: '#ca8a04', D: '#ea580c', F: '#dc2626', '?': '#6b7280' };

// Settings and the trusted list are read on every badge rebuild and navigation, so
// keep them in memory and drop the copy when storage changes.
let settingsP = null, trustedP = null, pausedP = null;
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;
  if (Object.keys(changes).some((k) => Object.hasOwn(DEFAULT_SETTINGS, k))) settingsP = null;
  if (TRUSTED_KEY in changes) trustedP = null;
  if (PAUSED_KEY in changes) pausedP = null;
});
const getSettings = () => (settingsP ??= chrome.storage.local.get(DEFAULT_SETTINGS).catch((e) => { settingsP = null; throw e; }))
  .then((s) => ({ ...s }));
const HOOK_BUDGET_MS = 600; // max time a feature's input hook may delay a report
const lateRefreshes = new Set(); // `${tabId}|${url}` already re-run after a slow hook (once each)
const getTrusted = () => (trustedP ??= chrome.storage.local.get({ [TRUSTED_KEY]: [] }).then((r) => r[TRUSTED_KEY])
  .catch((e) => { trustedP = null; throw e; })).then((t) => [...t]);
const getPaused = () => (pausedP ??= chrome.storage.local.get({ [PAUSED_KEY]: [] }).then((r) => r[PAUSED_KEY])
  .catch((e) => { pausedP = null; throw e; })).then((t) => [...t]);

// ---- Per-tab state ---------------------------------------------------------
// MV3 service workers are suspended when idle, so state is mirrored into
// chrome.storage.session (memory-only, cleared when the browser closes).
const cache = new Map(); // tabId -> Promise<state>
const saveTimers = new Map();
const badgeTimers = new Map();
const key = (tabId) => `tab:${tabId}`;

function emptyState(url, live) {
  return {
    url, live, loadId: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, committedAt: Date.now(),
    headers: null, headersSource: null, thirdParty: {}, libs: null, page: null, guards: {},
  };
}

function getState(tabId) {
  if (!cache.has(tabId)) {
    cache.set(tabId, chrome.storage.session.get(key(tabId)).then((r) => r[key(tabId)] ?? emptyState(null, false)));
  }
  return cache.get(tabId);
}

function setState(tabId, state) {
  cache.set(tabId, Promise.resolve(state));
  scheduleSave(tabId);
}

function scheduleSave(tabId) {
  clearTimeout(saveTimers.get(tabId));
  saveTimers.set(tabId, setTimeout(async () => {
    saveTimers.delete(tabId);
    const state = await getState(tabId);
    chrome.storage.session.set({ [key(tabId)]: state }).catch(() => {});
  }, 300));
}

function headersToObject(list = []) {
  const out = {};
  for (const { name, value } of list) {
    const n = name.toLowerCase();
    out[n] = out[n] ? `${out[n]}, ${value ?? ''}` : (value ?? '');
  }
  return out;
}

const originOf = (u) => { try { return new URL(u).origin; } catch { return null; } };

// ---- Network observation ---------------------------------------------------
// Top-level document headers: a new main_frame response means a new page, so reset.
chrome.webRequest.onHeadersReceived.addListener((d) => {
  if (d.tabId < 0) return;
  const state = emptyState(d.url, true);
  state.headers = headersToObject(d.responseHeaders);
  state.headersSource = 'live';
  setState(d.tabId, state);
  chrome.action.setBadgeText({ tabId: d.tabId, text: '' }).catch(() => {});
}, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }, ['responseHeaders']);

chrome.webRequest.onBeforeRequest.addListener((d) => {
  if (d.tabId < 0) return;
  if (d.type === 'main_frame') maybeBlock(d.tabId, d.url);
  else recordThirdParty(d.tabId, d.url); // counts third parties, including ones that end up blocked
}, { urls: ['http://*/*', 'https://*/*'] });

async function recordThirdParty(tabId, requestUrl) {
  let host;
  try { host = new URL(requestUrl).hostname; } catch { return; }
  const state = await getState(tabId);
  if (!state.url || !state.live) return;
  const reg = registrableDomain(host);
  if (reg === registrableDomain(new URL(state.url).hostname)) return;
  state.thirdParty[reg] = (state.thirdParty[reg] || 0) + 1;
  scheduleSave(tabId);
}

chrome.tabs.onRemoved.addListener((tabId) => {
  cache.delete(tabId);
  for (const k of lateRefreshes) if (k.startsWith(`${tabId}|`)) lateRefreshes.delete(k);
  chrome.storage.session.remove(key(tabId)).catch(() => {});
});

// ---- Block mode --------------------------------------------------------------
// MV3 can't block requests from webRequest, so as soon as a top-level
// navigation to an impersonation domain starts, we send the tab to our own
// warning page instead. The user can go back or explicitly trust the site.
async function maybeBlock(tabId, url) {
  if (!blockReasons(url).length) return;
  const [{ blockMode }, trusted, paused] = await Promise.all([getSettings(), getTrusted(), getPaused()]);
  const reg = registrableDomain(new URL(url).hostname);
  if (!blockMode || trusted.includes(reg) || paused.includes(reg)) return;
  const warning = chrome.runtime.getURL(`src/warning/warning.html?url=${encodeURIComponent(url)}`);
  chrome.tabs.update(tabId, { url: warning }).catch(() => {});
}

// ---- Messages ----------------------------------------------------------------
const LIB_NAME_RE = /^[A-Za-z.]{2,20}$/;
const LIB_VERSION_RE = /^[0-9][0-9A-Za-z.+-]{0,24}$/;

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const tabId = sender.tab?.id;
  switch (msg?.type) {
    case 'libs': {
      if (tabId == null || sender.frameId !== 0 || !Array.isArray(msg.libs)) return false;
      const libs = msg.libs.slice(0, 20)
        .filter((l) => LIB_NAME_RE.test(l?.name) && LIB_VERSION_RE.test(l?.version))
        .map((l) => ({ name: l.name, version: l.version }));
      updateTab(tabId, sender, (s) => { s.libs = libs; });
      return false;
    }

    case 'page':
      if (tabId == null || sender.frameId !== 0) return false;
      updateTab(tabId, sender, (s) => { s.page = sanitizePage(msg.data); });
      return false;

    case 'guard': { // findings from in-page guards (src/content/guards.js)
      if (tabId == null || sender.frameId !== 0 || typeof msg.kind !== 'string' || !/^[a-z-]{1,30}$/.test(msg.kind)) return false;
      let data;
      try {
        const json = JSON.stringify(msg.data ?? null);
        if (json.length > 4000) return false; // page-controlled: keep it small
        data = JSON.parse(json);
      } catch { return false; }
      updateTab(tabId, sender, (s) => { (s.guards ??= {})[msg.kind] = data; });
      return false;
    }

    case 'urlVerdict': // used by the pop-up blocker before offering "Open it anyway"
      if (typeof msg.url !== 'string' || msg.url.length > 4096) return false;
      sendResponse({ fails: blockReasons(msg.url).map((c) => c.detail) });
      return false;

    case 'domainVerdict': // used by the password-field watcher
      sendResponse({ fails: sender.tab?.url ? blockReasons(sender.tab.url).map((c) => c.detail) : [] });
      return false;

    case 'getReport':
      // Only our own extension pages (popup, report, options…) may request reports, never content scripts.
      if (!sender.url?.startsWith(chrome.runtime.getURL(''))) return false;
      buildTabReport(msg.tabId, { scan: true }).then(sendResponse, (e) => sendResponse({ error: String(e?.message || e) }));
      return true;

    case 'expandLink':
      expandLink(msg.url).then(sendResponse);
      return true;
  }
  const handler = featureHandlers.get(msg?.type);
  if (handler) {
    Promise.resolve().then(() => handler(msg, sender))
      .then(sendResponse, (e) => sendResponse({ error: String(e?.message || e) }));
    return true;
  }
  return false;
});

function updateTab(tabId, sender, mutate) {
  getState(tabId).then((s) => {
    if (originOf(s.url) !== originOf(sender.tab.url)) return;
    mutate(s);
    scheduleSave(tabId);
    scheduleBadge(tabId);
  });
}

// Page data comes from a content script on an untrusted page; keep only the shape we expect.
function sanitizePage(p) {
  if (!p || typeof p !== 'object') return null;
  const num = (v) => (Number.isFinite(v) ? v : 0);
  const str = (v, max = 200) => String(v ?? '').slice(0, max);
  const links = p.links || {};
  const code = p.code || {};
  return {
    passwordFields: num(p.passwordFields),
    forms: (Array.isArray(p.forms) ? p.forms : []).slice(0, 50).map((f) => ({
      actionHost: str(f.actionHost), crossSite: !!f.crossSite, insecure: !!f.insecure, hasPassword: !!f.hasPassword,
    })),
    mixedContent: { count: num(p.mixedContent?.count), examples: (p.mixedContent?.examples || []).slice(0, 3).map((e) => str(e)) },
    links: {
      total: num(links.total),
      counts: Object.fromEntries(Object.entries(links.counts || {}).slice(0, 20).map(([k, v]) => [str(k, 20), num(v)])),
      examples: Object.fromEntries(Object.entries(links.examples || {}).slice(0, 20).map(([k, v]) => [str(k, 20), str(v)])),
      mismatched: (links.mismatched || []).slice(0, 10).map((m) => ({ text: str(m.text, 100), host: str(m.host, 100) })),
    },
    code: {
      // The content script only ever sends a short masked preview, never a full secret.
      secrets: (Array.isArray(code.secrets) ? code.secrets : []).slice(0, 20)
        .map((s) => ({ type: str(s.type, 40), preview: str(s.preview, 8), public: !!s.public })),
      cdnScripts: num(code.cdnScripts),
      missingSri: num(code.missingSri),
      sriExamples: (code.sriExamples || []).slice(0, 3).map((e) => str(e, 100)),
    },
  };
}

// ---- History -----------------------------------------------------------------
const historyLocks = new Map(); // host -> Promise, serializes read-modify-write

function withHistory(host, fn) {
  const run = (historyLocks.get(host) ?? Promise.resolve()).then(async () => {
    const k = HISTORY_PREFIX + host;
    const { [k]: entry } = await chrome.storage.local.get(k);
    const next = fn(entry);
    if (next && next !== entry) await chrome.storage.local.set({ [k]: next });
    return historySummary(next ?? entry);
  });
  historyLocks.set(host, run.catch(() => {}));
  return run;
}

// ---- Report ------------------------------------------------------------------
async function refetchHeaders(url) {
  try {
    const res = await fetch(url, { credentials: 'omit', cache: 'no-store', redirect: 'follow' });
    res.body?.cancel().catch(() => {});
    return Object.fromEntries([...res.headers].map(([k, v]) => [k.toLowerCase(), v]));
  } catch {
    return null;
  }
}

async function requestPageScan(tabId) {
  try {
    const timeout = new Promise((resolve) => setTimeout(() => resolve(null), 1500));
    const data = await Promise.race([chrome.tabs.sendMessage(tabId, { type: 'scan' }, { frameId: 0 }), timeout]);
    return data ? sanitizePage(data) : null;
  } catch {
    return null; // content script not injected (tab opened before install, or restricted page)
  }
}

async function buildTabReport(tabId, { scan }) {
  const tab = await chrome.tabs.get(tabId);
  const url = tab.url;
  if (!url || !/^https?:/.test(url)) return { unsupported: true, url };

  let state = await getState(tabId);
  if (originOf(state.url) !== originOf(url)) {
    // Tab predates the extension, or was restored from the back/forward cache.
    state = emptyState(url, false);
    setState(tabId, state);
  }
  if (!state.headers) {
    state.headers = await refetchHeaders(url);
    state.headersSource = 'refetch';
    scheduleSave(tabId);
  }
  if (scan) {
    const fresh = await requestPageScan(tabId);
    if (fresh) { state.page = fresh; scheduleSave(tabId); }
  }
  const [cookies, settings, trusted] = await Promise.all([
    chrome.cookies.getAll({ url, ...(tab.cookieStoreId ? { storeId: tab.cookieStoreId } : {}) }).catch(() => null), getSettings(), getTrusted(),
  ]);

  // Feature modules can contribute extra checks (e.g. domain age). Each gets a
  // short time budget so a slow network lookup can't hold up the popup or the
  // badge; if it finishes late, refresh the badge once so the result shows up
  // (its own cache makes the second run fast).
  const extraChecks = {};
  const contributions = await Promise.all(inputHooks.map((hook) => {
    const run = Promise.resolve().then(() => hook({ url, tab, state, settings })).catch(() => null);
    let timedOut = false;
    const budget = new Promise((resolve) => setTimeout(() => { timedOut = true; resolve(null); }, HOOK_BUDGET_MS));
    run.then((value) => {
      const key = `${tabId}|${url}`;
      if (timedOut && value && !lateRefreshes.has(key)) {
        lateRefreshes.add(key);
        scheduleBadge(tabId);
      }
    });
    return Promise.race([run, budget]);
  }));
  for (const c of contributions) {
    if (c?.section && Array.isArray(c.checks)) (extraChecks[c.section] ??= []).push(...c.checks);
  }

  const report = buildReport({
    url,
    headers: state.headers,
    headersSource: state.headersSource,
    cookies,
    page: state.page,
    thirdParty: state.live ? state.thirdParty : null,
    libs: state.libs,
    guards: state.page ? (state.guards ?? {}) : null,
    extraChecks,
  });

  const host = report.host;
  report.trusted = trusted.includes(registrableDomain(host));
  report.paused = (await getPaused()).includes(registrableDomain(host));
  report.blocked = state.guards?.blocked ?? null; // pop-ups / notification requests held back on this page
  if (settings.history) {
    // Only record real page loads, so a partial re-fetch doesn't overwrite good data.
    const canRecord = state.live && state.page && report.score != null;
    report.history = await withHistory(host, (entry) => (canRecord ? recordVisit(entry, report, state.loadId) : entry));
  } else {
    report.history = null;
  }
  report.historyEnabled = settings.history;

  setBadge(tabId, report, isRegression(report.history));
  for (const fn of reportListeners) {
    try { fn(report, { tabId, tab, scan, settings }); } catch { /* a feature must not break reports */ }
  }
  return report;
}

// Badge: ✓ Safe · ! Be careful · ✕ Dangerous, plus ↓ when the site got worse since
// your last visit. The tooltip spells out the verdict and the one-line summary.
function setBadge(tabId, report, regressed) {
  if (report.paused) {
    chrome.action.setBadgeText({ tabId, text: 'off' }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#6b7280' }).catch(() => {});
    chrome.action.setTitle({ tabId, title: 'Site Health Check: paused on this site' }).catch(() => {});
    return;
  }
  const v = report.verdict ?? { key: 'unknown', badge: '', color: GRADE_COLORS['?'], label: '' };
  const text = v.badge ? v.badge + (regressed ? '↓' : '') : '';
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: v.color }).catch(() => {});
  chrome.action.setBadgeTextColor?.({ tabId, color: '#ffffff' })?.catch?.(() => {});
  const title = v.key === 'unknown' ? 'Site Health Check' : `Site Health Check: ${v.label}${regressed ? ' (got worse since your last visit)' : ''}\n${report.summary ?? ''}`;
  chrome.action.setTitle({ tabId, title }).catch(() => {});
}

function scheduleBadge(tabId) {
  clearTimeout(badgeTimers.get(tabId));
  badgeTimers.set(tabId, setTimeout(() => {
    badgeTimers.delete(tabId);
    buildTabReport(tabId, { scan: false }).catch(() => {});
  }, 800));
}

// ---- Short-link expansion (only on user click, only for known shorteners) ----
async function expandLink(raw) {
  let u;
  try { u = new URL(raw); } catch { return { error: 'Invalid URL' }; }
  if (!/^https?:$/.test(u.protocol) || !SHORTENERS.has(u.hostname.replace(/^www\./, ''))) {
    return { error: 'Only known URL shorteners can be expanded.' };
  }
  const opts = { credentials: 'omit', redirect: 'follow', cache: 'no-store' };
  try {
    let res = await fetch(u, { ...opts, method: 'HEAD' });
    if (res.status >= 400) res = await fetch(u, { ...opts, method: 'GET' });
    res.body?.cancel().catch(() => {});
    return { finalUrl: res.url };
  } catch {
    return { error: 'Could not reach the shortener.' };
  }
}

// ---- Feature modules -----------------------------------------------------------
// Each module in src/features/ exports register(ctx). Register listeners
// synchronously inside register() so they survive service-worker restarts.
const featureHandlers = new Map(); // message type -> (msg, sender) => response | Promise
const inputHooks = []; // ({ url, tab, state, settings }) => { section, checks } | null (may be async)
const reportListeners = []; // (report, { tabId, tab, scan, settings }) => void

const ctx = {
  getSettings,
  getTrusted,
  getPaused,
  getState,
  /** Handle runtime messages of a given type. Return value (or Promise) is sent back. */
  onMessage(type, fn) {
    if (featureHandlers.has(type)) throw new Error(`Duplicate message handler: ${type}`);
    featureHandlers.set(type, fn);
  },
  /** Contribute extra checks to every report: return { section, checks } or null. */
  addInputHook(fn) { inputHooks.push(fn); },
  /** Called after every report is built (popup open or badge refresh). */
  onReport(fn) { reportListeners.push(fn); },
};

for (const [name, feature] of Object.entries(features)) {
  try { feature.register?.(ctx); } catch (e) { console.error(`Feature ${name} failed to register`, e); }
}
