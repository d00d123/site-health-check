// Printable full report. In the extension it shows the report the popup saved
// to chrome.storage.session (`lastReport`); opened as a plain page it renders
// the demo report. All report text is page-controlled: textContent only.
import { explain } from '../lib/explain.js';

const $ = (id) => document.getElementById(id);
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;
const STATUS = {
  fail: ['✕', 'Failed'], warn: ['!', 'Warning'], pass: ['✓', 'Passed'], info: ['i', 'Info'], unknown: ['?', 'Not checked'],
};

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function labelled(cls, heading, text) {
  const p = el('p', cls);
  p.append(el('strong', null, `${heading}: `), text);
  return p;
}

function renderCheck(c) {
  const [icon, word] = STATUS[c.status] ?? STATUS.unknown;
  const li = el('li', `check ${c.status}`);
  const badge = el('span', 'icon', icon);
  badge.setAttribute('aria-hidden', 'true');
  const body = el('div', 'c-body');
  const title = el('div', 'c-title');
  title.append(el('span', 'c-label', c.label), el('span', 'c-status', word));
  body.append(title);
  if (c.detail) body.append(el('p', 'c-detail', c.detail));
  const { why, whatToDo } = explain(c.id);
  body.append(labelled('c-why', 'Why it matters', why));
  if (c.status === 'fail' || c.status === 'warn') {
    body.append(labelled('c-todo', 'What to do', whatToDo));
    if (c.fix) {
      const p = el('p', 'c-fix');
      p.append(el('strong', null, 'For the site owner: '), el('code', null, c.fix));
      body.append(p);
    }
  }
  li.append(badge, body);
  return li;
}

function count(s, status) {
  return s.checks.filter((c) => c.status === status).length;
}

function renderSection(s) {
  const section = el('section', 'r-section');
  const id = `section-${s.id}`;
  section.setAttribute('aria-labelledby', id);
  const h = el('h2', 'r-section-title');
  h.id = id;
  const pill = el('span', 'pill', s.score != null ? `${s.grade} · ${s.score}` : s.grade);
  pill.dataset.grade = s.grade;
  h.append(el('span', null, s.title), pill);
  const list = el('ul', 'checks');
  s.checks.forEach((c) => list.append(renderCheck(c)));
  section.append(h, list);
  return section;
}

function overviewRow(s) {
  const tr = el('tr');
  const grade = el('td');
  const pill = el('span', 'pill', s.grade);
  pill.dataset.grade = s.grade;
  grade.append(pill);
  tr.append(el('th', null, s.title), grade, el('td', null, s.score ?? '–'),
    el('td', null, String(count(s, 'fail'))), el('td', null, String(count(s, 'warn'))));
  tr.firstChild.scope = 'row';
  return tr;
}

const CHANGE_TEXT = {
  'grade-down': (c) => `Safety changed from ${c.from} to ${c.to}`,
  'grade-up': (c) => `Safety improved from ${c.from} to ${c.to}`,
  worse: (c) => `${c.label}: now ${c.to === 'fail' ? 'failing' : 'a warning'}`,
  better: (c) => `${c.label}: fixed`,
  'new-tracker': (c) => `New tracker: ${c.label}`,
};

function renderHistory(h) {
  if (!h?.visits?.length) return;
  $('history-section').hidden = false;
  $('history-sub').textContent = h.previousVisit
    ? `${h.visits.length} visits since ${new Date(h.firstSeen).toLocaleDateString()}. Last visit before this one: ${new Date(h.previousVisit).toLocaleString()}.`
    : 'This was the first saved visit to this site.';
  const list = $('history-changes');
  for (const c of h.changes ?? []) {
    const text = CHANGE_TEXT[c.kind]?.(c);
    if (text) list.append(el('li', null, text));
  }
  if (h.previousVisit && !list.childElementCount) list.append(el('li', null, 'No security changes since the last visit.'));
}

function render(r) {
  document.title = `Site Health Check: ${r.host}`;
  $('host').textContent = r.host;
  $('url').textContent = r.url;
  const when = new Date(r.generatedAt);
  $('scanned').textContent = Number.isNaN(when.getTime()) ? '–' : when.toLocaleString();
  const v = r.verdict ?? { key: 'unknown', icon: '?', label: 'Not checked' };
  $('grade').dataset.grade = { safe: 'A', caution: 'C', danger: 'F' }[v.key] ?? '?'; // reuse the A/C/F colours
  $('grade').setAttribute('aria-label', `Safety: ${v.label}`);
  $('grade-letter').textContent = v.icon;
  $('grade-score').textContent = v.label;
  $('summary').textContent = `${r.summary ?? ''} Security setup: ${r.setup?.grade ?? '?'} · Tracking: ${r.tracking?.label ?? 'Unknown'} · ${r.counts.fail} failed · ${r.counts.warn} warnings · ${r.counts.pass} passed`;

  $('critical').hidden = !r.critical?.length;
  if (r.critical?.length) $('critical').textContent = `Critical: ${r.critical.join(' · ')}`;
  $('trusted').hidden = !r.trusted;
  $('notes').hidden = !r.notes?.length;
  $('notes').textContent = (r.notes ?? []).join(' ');

  $('overview').replaceChildren(...r.sections.map(overviewRow));
  $('sections').replaceChildren(...r.sections.map(renderSection));

  if (r.trackers?.length) {
    $('trackers-section').hidden = false;
    $('trackers').textContent = r.trackers.join(', ');
  }
  renderHistory(r.history);
  $('print').disabled = false;
}

function showMessage(title, message) {
  $('host').textContent = title;
  $('content').replaceChildren(el('p', 'empty', message));
}

async function load() {
  if (!isExtension) {
    $('mode-note').hidden = false;
    const { buildDemoReport } = await import('../popup/demo-report.js');
    return render(buildDemoReport());
  }
  const { lastReport } = await chrome.storage.session.get('lastReport');
  if (!lastReport?.sections) {
    return showMessage('No report yet', 'Open the Site Health Check popup on a website and choose Export → Print / Save as PDF.');
  }
  render(lastReport);
}

$('print').addEventListener('click', () => window.print());
load().catch((e) => showMessage('Error', String(e?.message || e)));
