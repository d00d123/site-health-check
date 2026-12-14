import { test } from 'node:test';
import assert from 'node:assert/strict';
import { recordVisit, historySummary, diffSnapshots, snapshot, isRegression, SESSION_GAP_MS, MAX_VISITS } from '../src/lib/history.js';

const check = (id, status, label = id) => ({ id, status, label, detail: '' });
const report = ({ score = 90, grade = 'A', checks = [], trackers = [] } = {}) => ({
  score, grade, trackers,
  sections: [{ id: 'transport', checks }],
});

const HOUR = 3_600_000;

test('first visit has no previous visit or changes', () => {
  const e = recordVisit(null, report(), 'a', 1000);
  const s = historySummary(e);
  assert.equal(s.previousVisit, null);
  assert.deepEqual(s.changes, []);
  assert.equal(s.visits.length, 1);
});

test('reloads within the session gap update the same visit', () => {
  let e = recordVisit(null, report(), 'a', 0);
  e = recordVisit(e, report({ score: 80, grade: 'B' }), 'b', SESSION_GAP_MS - 1);
  assert.equal(e.visits.length, 1);
  assert.equal(e.visits[0].grade, 'B');
  assert.equal(e.prev, null);
});

test('a later visit detects regressions, fixes and new trackers', () => {
  let e = recordVisit(null, report({ checks: [check('csp', 'pass'), check('hsts', 'fail')], trackers: ['Google Analytics'] }), 'a', 0);
  e = recordVisit(e, report({ score: 70, grade: 'C', checks: [check('csp', 'fail'), check('hsts', 'pass'), check('mixed', 'warn')], trackers: ['Google Analytics', 'Hotjar'] }), 'b', 48 * HOUR);
  const s = historySummary(e);
  assert.equal(s.previousVisit, 0);
  const kinds = s.changes.map((c) => `${c.kind}:${c.label ?? c.to}`);
  assert.deepEqual(kinds.sort(), ['better:hsts', 'grade-down:Be careful', 'new-tracker:Hotjar', 'worse:csp', 'worse:mixed'].sort());
  assert.ok(isRegression(s));
});

test('sections with unmeasured checks are not compared', () => {
  const prev = snapshot(report({ checks: [check('csp', 'pass'), check('links', 'unknown')] }));
  const cur = snapshot(report({ checks: [check('csp', 'fail'), check('links', 'pass')] }));
  assert.deepEqual(diffSnapshots(prev, cur).filter((c) => c.kind === 'worse'), []);
});

test('visit list is capped', () => {
  let e = null;
  for (let i = 0; i < MAX_VISITS + 5; i++) e = recordVisit(e, report(), `v${i}`, i * 2 * SESSION_GAP_MS);
  assert.equal(e.visits.length, MAX_VISITS);
});

test('no changes is not a regression', () => {
  let e = recordVisit(null, report({ checks: [check('csp', 'pass')] }), 'a', 0);
  e = recordVisit(e, report({ checks: [check('csp', 'pass')] }), 'b', 5 * HOUR);
  assert.equal(isRegression(historySummary(e)), false);
});

test('only a verdict drop counts as a regression', () => {
  assert.equal(isRegression({ changes: [{ kind: 'new-tracker' }, { kind: 'worse' }] }), false);
  assert.equal(isRegression({ changes: [{ kind: 'grade-down' }] }), true);
});
