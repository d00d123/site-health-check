import { toMarkdown, GROUPS } from '../lib/scoring.js';
import { verdictFor } from '../lib/verdict.js';
import { registrableDomain } from '../lib/domain.js';
import { DEFAULT_SETTINGS, TRUSTED_KEY, PAUSED_KEY } from '../lib/settings.js';
import { explain } from '../lib/explain.js';
import { renderInvestigate } from '../toolkit/investigate.js';
import { toolkitPath } from '../lib/lookups.js';

const $ = (id) => document.getElementById(id);
const ICONS = { pass: '✓', warn: '!', fail: '✕', info: 'i', unknown: '?' };
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;

let report = null;
let tabId = null;
let settings = { ...DEFAULT_SETTINGS };

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text; // report text can contain page-controlled strings
  return n;
}

function timeAgo(t) {
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return d === 1 ? 'yesterday' : `${d} days ago`;
}

// Held-back notification requests (e.g. asked on page load) can be allowed per site here.
function allowNotificationsButton() {
  const btn = el('button', 'link', 'Allow notifications from this site');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    let origin;
    try { origin = new URL(tab?.url).origin; } catch { return; }
    const { notifAllowed = [] } = await chrome.storage.local.get({ notifAllowed: [] });
    if (!notifAllowed.includes(origin)) await chrome.storage.local.set({ notifAllowed: [...notifAllowed, origin] });
    btn.replaceWith('Allowed. Reload the page, then turn notifications on in the site.');
  });
  return btn;
}

// ---- Checks & sections -------------------------------------------------------
const STATUS_NAME = { pass: 'Passed', warn: 'Warning', fail: 'Problem', info: 'Note', unknown: 'Not checked' };
/** The coloured ✓ ! ✕ circle, named for screen readers. */
function statusIcon(status) {
  const icon = el('span', 'icon', ICONS[status]);
  icon.setAttribute('role', 'img');
  icon.setAttribute('aria-label', STATUS_NAME[status] ?? status);
  return icon;
}
function renderCheck(c) {
  const li = el('li', `check ${c.status}`);
  li.append(statusIcon(c.status));
  const body = el('div');
  body.append(el('div', 'c-label', c.label), el('div', 'c-detail', c.detail));
  // "Why?" shows the plain-English explanation for just this check.
  const why = el('button', 'link why', 'Why?');
  why.type = 'button';
  why.setAttribute('aria-expanded', 'false');
  why.addEventListener('click', () => {
    const open = why.getAttribute('aria-expanded') === 'true';
    if (open) body.querySelector('.c-explain')?.remove();
    else body.append(renderExplanation(c));
    why.setAttribute('aria-expanded', String(!open));
    why.textContent = open ? 'Why?' : 'Hide';
  });
  body.append(why);
  li.append(body);
  return li;
}

function explainLine(cls, heading, text) {
  const p = el('p', cls);
  p.append(el('strong', null, `${heading}: `), text);
  return p;
}

function renderExplanation(c) {
  const { why, whatToDo } = explain(c.id);
  const box = el('div', 'c-explain');
  box.append(explainLine('c-why', 'Why it matters', why));
  if (c.status === 'fail' || c.status === 'warn') box.append(explainLine('c-todo', 'What to do', whatToDo));
  return box;
}

const sectionOpen = new Map(); // remembers open/closed sections across re-renders

function renderSection(s) {
  const details = el('details', 'section');
  details.dataset.section = s.id;
  const fails = s.checks.filter((c) => c.status === 'fail').length;
  const warns = s.checks.filter((c) => c.status === 'warn').length;
  details.open = sectionOpen.get(s.id) ?? s.checks.some((c) => c.critical && c.status === 'fail');
  details.addEventListener('toggle', () => sectionOpen.set(s.id, details.open));

  const summary = el('summary');
  const counts = el('span', 's-counts');
  const count = (cls, text, label) => { const s = el('span', cls, text); s.setAttribute('role', 'img'); s.setAttribute('aria-label', label); return s; };
  if (fails) counts.append(count('f', `${fails} ✕`, `${fails} problem${fails === 1 ? '' : 's'}`));
  if (warns) counts.append(count('w', `${warns} !`, `${warns} warning${warns === 1 ? '' : 's'}`));
  const pill = el('span', 'pill', s.score ?? '–');
  pill.dataset.grade = s.grade;
  pill.title = `Grade ${s.grade}`;
  summary.append(el('span', 's-title', s.title), counts, pill);

  const list = el('ul', 'checks');
  s.checks.forEach((c) => list.append(renderCheck(c)));
  details.append(summary, list);
  return details;
}

function renderSectionGroups(r) {
  const out = [];
  for (const [group, meta] of Object.entries(GROUPS)) {
    const sections = r.sections.filter((s) => (s.group ?? 'setup') === group);
    if (!sections.length) continue;
    const head = el('div', 'group-head');
    const title = el('h2', 'group-title', meta.title);
    let pill;
    if (group === 'safety') {
      const v = r.verdict ?? verdictFor(r.score);
      pill = el('span', 'pill verdict-pill', v.label);
      pill.dataset.verdict = v.key;
    } else if (group === 'tracking') {
      pill = el('span', 'pill level-pill', r.tracking?.label ?? 'Unknown');
      pill.dataset.level = r.tracking?.key ?? 'unknown';
    } else {
      pill = el('span', 'pill', r.setup?.grade ?? '?');
      pill.dataset.grade = r.setup?.grade ?? '?';
    }
    head.append(title, pill);
    head.title = meta.description;
    out.push(head, ...sections.map(renderSection));
  }
  return out;
}

// ---- "What you should know" ------------------------------------------------------
function renderTopIssues(r) {
  const box = $('top-issues');
  box.replaceChildren();
  box.hidden = r.score == null;
  if (box.hidden) return;
  const issues = r.topIssues ?? [];
  box.classList.toggle('clear', issues.length === 0);
  box.append(el('h2', 'ti-title', issues.length ? 'What you should know' : 'Looks good'));
  box.querySelector('.ti-title').id = 'top-issues-title';
  if (!issues.length) {
    box.append(el('p', 'ti-clear', 'No problems found on this page.'));
    return;
  }
  const list = el('ul', 'ti-list');
  for (const issue of issues) {
    const li = el('li');
    const btn = el('button', `ti-item ${issue.status}`);
    btn.type = 'button';
    btn.append(statusIcon(issue.status));
    const body = el('span', 'ti-body');
    body.append(el('span', 'ti-label', issue.label), el('span', 'ti-detail', issue.detail));
    btn.append(body);
    btn.title = 'Show details';
    btn.addEventListener('click', () => {
      const details = document.querySelector(`details[data-section="${issue.section}"]`);
      if (!details) return;
      details.open = true;
      sectionOpen.set(issue.section, true);
      details.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    li.append(btn);
    list.append(li);
  }
  box.append(list);
}

// ---- History card --------------------------------------------------------------
const NS = 'http://www.w3.org/2000/svg';

function sparkline(visits) {
  const pts = visits.filter((v) => v.score != null).slice(-20);
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 120 32');
  svg.setAttribute('class', 'spark');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `Score over the last ${pts.length} visits: ${pts.map((p) => p.score).join(', ')}`);
  if (pts.length < 2) return svg;
  const x = (i) => 4 + (i * 112) / (pts.length - 1);
  const y = (s) => 28 - (s / 100) * 24;
  const line = document.createElementNS(NS, 'polyline');
  line.setAttribute('points', pts.map((p, i) => `${x(i)},${y(p.score)}`).join(' '));
  line.setAttribute('class', 'spark-line');
  svg.append(line);
  const last = pts.at(-1);
  const dot = document.createElementNS(NS, 'circle');
  dot.setAttribute('cx', x(pts.length - 1));
  dot.setAttribute('cy', y(last.score));
  dot.setAttribute('r', '3');
  dot.setAttribute('class', `spark-dot v-${verdictFor(last.score).key}`);
  svg.append(dot);
  return svg;
}

const CHANGE_TEXT = {
  'grade-down': (c) => [`Safety changed from ${c.from} to ${c.to}`, 'bad'],
  'grade-up': (c) => [`Safety improved from ${c.from} to ${c.to}`, 'good'],
  worse: (c) => [`${c.label}: now ${c.to === 'fail' ? 'failing' : 'a warning'}`, 'bad'],
  better: (c) => [`${c.label}: fixed`, 'good'],
  'new-tracker': (c) => [`New tracker: ${c.label}`, 'bad'],
};

function renderHistory(h, enabled) {
  const box = $('history');
  box.replaceChildren();
  box.hidden = !enabled;
  if (!enabled) return;
  box.classList.remove('alert');

  if (!h || !h.previousVisit) {
    box.append(el('div', 'h-title', 'First visit'));
    box.append(el('div', 'h-sub', "This visit is saved. You'll get an alert if this site's security gets worse later."));
    return;
  }

  const head = el('div', 'h-head');
  const text = el('div');
  text.append(el('div', 'h-title', `Since your last visit ${timeAgo(h.previousVisit)}`));
  text.append(el('div', 'h-sub', `${h.visits.length} visits since ${new Date(h.firstSeen).toLocaleDateString()}`));
  head.append(text, sparkline(h.visits));
  box.append(head);

  if (!h.changes.length) {
    box.append(el('div', 'h-none', 'No security changes.'));
    return;
  }
  const list = el('ul', 'h-changes');
  for (const c of h.changes.slice(0, 8)) {
    const [msg, tone] = CHANGE_TEXT[c.kind](c);
    list.append(el('li', tone, msg));
  }
  if (h.changes.length > 8) list.append(el('li', 'more', `+${h.changes.length - 8} more`));
  box.append(list);
  if (h.changes.some((c) => CHANGE_TEXT[c.kind](c)[1] === 'bad')) box.classList.add('alert');
}

// ---- Page ----------------------------------------------------------------------
function render(r) {
  report = r;
  $('host').textContent = r.host;
  const v = r.verdict ?? verdictFor(r.score);
  $('verdict').dataset.verdict = v.key;
  $('verdict-icon').textContent = v.icon;
  $('verdict-label').textContent = v.label;
  $('verdict-summary').textContent = r.summary ?? '';
  $('verdict').title = r.score != null ? `Safety score ${r.score}/100` : '';
  const setup = r.setup ?? { grade: '?', score: null };
  $('setup-chip').dataset.grade = setup.grade;
  $('setup-grade').textContent = setup.grade;
  $('setup-chip').title = `Security setup ${setup.grade}${setup.score != null ? ` (${setup.score}/100)` : ''}: how well the site's owner protects visitors. A low grade doesn't mean the site is dangerous.`;
  const tracking = r.tracking ?? { key: 'unknown', label: 'Unknown' };
  $('tracking-chip').dataset.level = tracking.key;
  $('tracking-level').textContent = tracking.label;
  $('tracking-chip').title = `Tracking: ${tracking.label}${r.trackers?.length ? ` (${r.trackers.length} known tracker${r.trackers.length === 1 ? '' : 's'})` : ''}`;

  $('critical').hidden = !r.critical.length;
  $('critical').textContent = r.critical.length ? `Critical: ${r.critical.join(' · ')}` : '';
  $('trusted').hidden = !r.trusted;
  $('paused').hidden = !r.paused;
  $('pause-site').hidden = !isExtension || !!r.paused || !r.host;
  $('notice').hidden = !r.notes.length;
  $('notice').textContent = r.notes.join(' ');
  renderTopIssues(r);
  const blocked = [];
  if (r.blocked?.popups) blocked.push(`${r.blocked.popups} pop-up${r.blocked.popups === 1 ? '' : 's'}`);
  if (r.blocked?.notifications) blocked.push(`${r.blocked.notifications} notification request${r.blocked.notifications === 1 ? '' : 's'}`);
  $('blocked').hidden = !blocked.length;
  $('blocked').textContent = blocked.length ? `Blocked on this page: ${blocked.join(' and ')}.` : '';
  if (r.blocked?.notifications && isExtension) $('blocked').append(' ', allowNotificationsButton());
  renderInvestigate($('investigate'), r.host);
  renderHistory(r.history, r.historyEnabled !== false);

  $('section-list').replaceChildren(...renderSectionGroups(r));
  setReportActions(true);
}

function setReportActions(enabled) {
  for (const id of ['copy', 'save-pdf']) $(id).disabled = !enabled;
}

function showMessage(host, message) {
  $('host').textContent = host;
  $('section-list').replaceChildren(el('div', 'empty', message));
  setReportActions(false);
}

async function loadSettings() {
  settings = isExtension
    ? { ...DEFAULT_SETTINGS, ...(await chrome.storage.local.get(DEFAULT_SETTINGS)) }
    : { ...DEFAULT_SETTINGS };
}

// ---- Save as PDF ---------------------------------------------------------------
async function openPrintableReport(r) {
  if (!isExtension) {
    window.open('../report/report.html', '_blank', 'noopener');
    return;
  }
  await chrome.storage.session.set({ lastReport: r });
  await chrome.tabs.create({ url: chrome.runtime.getURL('src/report/report.html') });
  window.close();
}

function flash(btn, text, original) {
  btn.textContent = text;
  setTimeout(() => { btn.textContent = original; }, 1500);
}

async function load() {
  await loadSettings();
  if (!isExtension) {
    // Opened as a plain web page: render a sample report so the UI can be previewed.
    document.body.classList.add('demo');
    const { buildDemoReport } = await import('./demo-report.js');
    render(buildDemoReport());
    $('rescan').disabled = true;
    setupClearCookies(report.host);
    return;
  }

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab?.id;
  const r = await chrome.runtime.sendMessage({ type: 'getReport', tabId });
  if (!r || r.error) return showMessage('Error', r?.error || 'Could not build a report.');
  if (r.unsupported) {
    $('rescan').disabled = true;
    return showMessage('Not a website', 'Open a regular http:// or https:// page to run a health check.');
  }
  render(r);
  setupClearCookies(r.host).catch(() => { $('site-actions').hidden = true; });
}

$('copy').addEventListener('click', async () => {
  if (!report) return;
  try {
    await navigator.clipboard.writeText(toMarkdown(report));
    flash($('copy'), 'Copied ✓', 'Copy report');
  } catch {
    flash($('copy'), 'Copy failed', 'Copy report');
  }
});

$('save-pdf').addEventListener('click', () => {
  if (!report) return;
  openPrintableReport(report).catch((e) => showMessage('Error', String(e?.message || e)));
});

// ---- Clear cookies for this site -----------------------------------------------
const cookieState = { domain: null, count: null, storagePermission: false };

function showCookieView(view) {
  $('clear-cookies').hidden = view !== 'button';
  $('cookie-confirm').hidden = view !== 'confirm';
  $('cookie-result').hidden = view !== 'result';
}

async function setupClearCookies(host) {
  $('site-actions').hidden = false;
  if (!isExtension) {
    // Preview: show the control, but there's nothing to clear.
    Object.assign(cookieState, { domain: host, count: null, storagePermission: true });
    $('clear-cookies-label').textContent = `Clear site data for ${host}`;
    return showCookieView('button');
  }
  const r = await chrome.runtime.sendMessage({ type: 'siteCookies', tabId }).catch(() => null);
  if (!r || r.error) { $('site-actions').hidden = true; return; }
  Object.assign(cookieState, r);
  if (!r.count && !r.storagePermission) {
    $('cookie-result').textContent = `No cookies stored for ${r.domain}.`;
    return showCookieView('result');
  }
  $('clear-cookies-label').textContent = r.count
    ? `Clear site data for ${r.domain} (${r.count} cookie${r.count === 1 ? '' : 's'})`
    : `Clear site data for ${r.domain}`;
  showCookieView('button');
}

$('clear-cookies').addEventListener('click', () => {
  const { domain, count } = cookieState;
  $('cookie-confirm-text').textContent = count === 0
    ? `${domain} has no cookies right now. You can still clear what it has stored on your computer.`
    : count
      ? `This removes ${count} cookie${count === 1 ? '' : 's'} for ${domain} and its subdomains. You'll be signed out there.`
      : `This removes the cookies for ${domain} and its subdomains. You'll be signed out there.`;
  $('storage-row').hidden = !cookieState.storagePermission;
  $('storage-off').hidden = cookieState.storagePermission;
  showCookieView('confirm');
  $('cookie-no').focus();
});

$('enable-storage').addEventListener('click', () => {
  if (!isExtension) return;
  chrome.tabs.create({ url: chrome.runtime.getURL('src/options/options.html#site-data') });
  window.close();
});

$('cookie-no').addEventListener('click', () => { showCookieView('button'); $('clear-cookies').focus(); });

$('cookie-yes').addEventListener('click', async () => {
  const result = $('cookie-result');
  result.replaceChildren();
  if (!isExtension) {
    result.textContent = 'Preview mode: nothing was cleared.';
    return showCookieView('result');
  }
  $('cookie-yes').disabled = true;
  const includeStorage = cookieState.storagePermission && $('include-storage').checked;
  const r = await chrome.runtime.sendMessage({ type: 'clearSiteData', tabId, includeStorage }).catch((e) => ({ error: e.message }));
  $('cookie-yes').disabled = false;
  if (!r || r.error) {
    result.textContent = `Couldn't clear cookies${r?.error ? `: ${r.error}` : ''}.`;
    return showCookieView('result');
  }
  const storageText = { cleared: ' and its stored data', failed: '', 'no-permission': '', skipped: '' }[r.storage] ?? '';
  result.append(`Cleared ${r.removed} cookie${r.removed === 1 ? '' : 's'}${storageText} for ${r.domain}${r.failed ? ` (${r.failed} cookie${r.failed === 1 ? '' : 's'} couldn't be removed)` : ''}. `);
  if (r.storage === 'failed') result.append(`Stored data couldn't be cleared${r.storageError ? ` (${r.storageError})` : ''}. `);
  if (r.storage === 'no-permission') result.append('Stored data wasn\'t cleared because the permission is off. ');
  const reload = el('button', 'link', 'Reload the page');
  reload.type = 'button';
  reload.addEventListener('click', async () => { await chrome.tabs.reload(tabId); window.close(); });
  result.append(reload);
  showCookieView('result');
});

// ---- "What do these mean?" -------------------------------------------------------
function setGradeHelp(open) {
  $('grade-help').hidden = !open;
  $('grade-help-toggle').setAttribute('aria-expanded', String(open));
  $('grade-help-toggle').textContent = open ? 'Hide explanation' : 'What do these mean?';
}
$('grade-help-toggle').addEventListener('click', () => setGradeHelp($('grade-help').hidden));
(async () => {
  // Shown once automatically so first-time users learn the difference.
  if (!isExtension) return;
  const { seenGradeHelp } = await chrome.storage.local.get({ seenGradeHelp: false });
  if (!seenGradeHelp) {
    setGradeHelp(true);
    chrome.storage.local.set({ seenGradeHelp: true });
  }
})().catch(() => {});

// Open the toolkit, prefilled with the current site when there is one.
$('open-toolkit').addEventListener('click', () => {
  const subject = report?.host ?? '';
  if (isExtension) {
    chrome.tabs.create({ url: chrome.runtime.getURL(toolkitPath(subject)) });
    window.close();
  } else {
    window.open(`../toolkit/toolkit.html${subject ? `?q=${encodeURIComponent(subject)}` : ''}`, '_blank', 'noopener');
  }
});

$('open-audit').addEventListener('click', () => {
  if (isExtension) {
    chrome.runtime.sendMessage({ type: 'openAudit' }).catch(() => {});
    window.close();
  } else {
    window.open('../audit/audit.html', '_blank', 'noopener');
  }
});

$('open-options').addEventListener('click', () => {
  if (isExtension) {
    chrome.runtime.openOptionsPage();
    window.close();
  } else {
    window.open('../options/options.html', '_blank', 'noopener');
  }
});

$('rescan').addEventListener('click', async () => {
  if (tabId == null) return;
  await chrome.tabs.reload(tabId);
  window.close();
});

// Pause / resume Site Health Check on this site (by registrable domain).
async function setPaused(on) {
  if (!isExtension || !report?.host) return;
  const reg = registrableDomain(report.host);
  const { [PAUSED_KEY]: list = [] } = await chrome.storage.local.get({ [PAUSED_KEY]: [] });
  const next = on ? [...new Set([...list, reg])] : list.filter((d) => d !== reg);
  await chrome.storage.local.set({ [PAUSED_KEY]: next });
  location.reload(); // re-render the popup and the badge
}
$('pause-site').addEventListener('click', () => { setPaused(true).catch(() => {}); });
$('resume').addEventListener('click', () => { setPaused(false).catch(() => {}); });

$('untrust').addEventListener('click', async () => {
  if (!isExtension || !report) return;
  const reg = registrableDomain(report.host);
  const { [TRUSTED_KEY]: list = [] } = await chrome.storage.local.get(TRUSTED_KEY);
  await chrome.storage.local.set({ [TRUSTED_KEY]: list.filter((d) => d !== reg) });
  $('trusted').hidden = true;
});


setReportActions(false);
load().catch((e) => showMessage('Error', String(e?.message || e)));
