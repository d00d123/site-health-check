import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildReport, gradeFor, toMarkdown } from '../src/lib/scoring.js';
import { buildDemoReport } from '../src/popup/demo-report.js';

const GOOD = {
  url: 'https://example.com/',
  headers: {
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=()',
  },
  cookies: [{ name: 'sid', secure: true, httpOnly: true, sameSite: 'lax' }],
  page: { passwordFields: 0, forms: [], mixedContent: { count: 0 }, links: { total: 20, counts: {} } },
 
  thirdParty: {},
};

test('grade thresholds', () => {
  assert.equal(gradeFor(95), 'A');
  assert.equal(gradeFor(85), 'B');
  assert.equal(gradeFor(59), 'F');
  assert.equal(gradeFor(null), '?');
});

test('a well-configured site scores A', () => {
  const r = buildReport(GOOD);
  assert.equal(r.grade, 'A');
  assert.equal(r.score, 100);
  assert.equal(r.counts.fail, 0);
  assert.deepEqual(r.notes, []);
});

test('a critical phishing signal caps the grade at F', () => {
  const r = buildReport({ ...GOOD, url: 'https://xn--80ak6aa92e.com/' });
  assert.equal(r.grade, 'F');
  assert.ok(r.critical.length > 0);
});

test('sections with nothing measured are excluded from the score', () => {
  const r = buildReport({ ...GOOD, page: null, thirdParty: null });
  const links = r.sections.find((s) => s.id === 'links');
  assert.equal(links.score, null);
  assert.equal(links.grade, '?');
  assert.equal(r.grade, 'A');
  assert.ok(r.notes.length > 0);
});

test('checks are sorted worst-first', () => {
  const r = buildReport({ ...GOOD, headers: {} });
  const t = r.sections.find((s) => s.id === 'transport');
  assert.equal(t.checks[0].status, 'fail');
  assert.equal(t.checks.at(-1).status, 'pass');
});

test('demo report builds and renders to markdown', () => {
  const r = buildDemoReport();
  assert.ok(['B', 'C', 'D'].includes(r.grade), `demo grade was ${r.grade}`);
  const md = toMarkdown(r);
  assert.match(md, /^# Site Health Check: shop\.example\.com/);
  assert.match(md, /## Trackers\b/);
  assert.match(md, /Hotjar/);
});

test('Safety verdict, Security setup and Tracking are separate', () => {
  // Legit site with weak headers: safe to use, but poorly configured.
  const r = buildReport({ ...GOOD, headers: {} });
  assert.equal(r.verdict.key, 'safe');
  assert.ok(['C', 'D', 'F'].includes(r.setup.grade), `setup was ${r.setup.grade}`);
  assert.equal(r.tracking.key, 'none');
  assert.equal(r.summary, "Safe to use, but the site's own security setup is weak.");
});

test('a critical finding is Dangerous and the summary names it', () => {
  const r = buildReport({ ...GOOD, url: 'https://xn--80ak6aa92e.com/' });
  assert.equal(r.verdict.key, 'danger');
  assert.match(r.summary, /apple\.com/);
});

test('plain HTTP caps Safety at C', () => {
  const r = buildReport({ ...GOOD, url: 'http://example.com/' });
  assert.equal(r.safety.grade, 'C');
});

test('topIssues puts critical and Safety issues first', () => {
  const r = buildReport({ ...GOOD, url: 'https://xn--80ak6aa92e.com/', headers: {} });
  assert.equal(r.topIssues.length, 3);
  assert.equal(r.topIssues[0].id, 'lookalike');
  assert.equal(r.topIssues[0].critical, true);
});

test('settings presets: defaults are Balanced, and every preset round-trips', async () => {
  const { PRESETS, presetOf, DEFAULT_SETTINGS } = await import('../src/lib/settings.js');
  assert.equal(presetOf(DEFAULT_SETTINGS), 'balanced');
  for (const [name, p] of Object.entries(PRESETS)) assert.equal(presetOf({ ...DEFAULT_SETTINGS, ...p.values }), name);
  assert.equal(presetOf({ ...DEFAULT_SETTINGS, linkInspector: false }), 'custom');
});
