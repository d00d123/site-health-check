import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verdictFor, verdictForReport, trackingLevelFor, summaryFor } from '../src/lib/verdict.js';

test('verdict thresholds', () => {
  assert.equal(verdictFor(100).key, 'safe');
  assert.equal(verdictFor(80).key, 'safe');
  assert.equal(verdictFor(79).key, 'caution');
  assert.equal(verdictFor(74).key, 'caution', 'plain HTTP cap');
  assert.equal(verdictFor(59).key, 'danger');
  assert.equal(verdictFor(45).key, 'danger', 'critical cap');
  assert.equal(verdictFor(null).key, 'unknown');
});

test('tracking levels', () => {
  assert.equal(trackingLevelFor(100, 0).key, 'none');
  assert.equal(trackingLevelFor(100, 2).key, 'low', 'CDN-only third parties still count as low');
  assert.equal(trackingLevelFor(85).key, 'low');
  assert.equal(trackingLevelFor(70).key, 'medium');
  assert.equal(trackingLevelFor(40).key, 'high');
  assert.equal(trackingLevelFor(null).key, 'unknown');
});

test('summary ties the verdict and facets together', () => {
  const base = { score: 95, topIssues: [], critical: [], trackers: [] };
  assert.equal(summaryFor({ ...base, setup: { grade: 'A' }, tracking: { key: 'none' } }), 'Safe to use. No warning signs found.');
  assert.equal(summaryFor({ ...base, setup: { grade: 'D' }, tracking: { key: 'high' }, trackers: ['A', 'B', 'C', 'D', 'E'] }),
    "Safe to use, but the site's own security setup is weak and it uses 5 trackers.");
  assert.equal(summaryFor({ ...base, setup: { grade: 'B' }, tracking: { key: 'medium' }, trackers: ['A'] }), 'Safe to use, but it uses 1 tracker.');
  assert.equal(summaryFor({ ...base, score: 70, topIssues: [{ group: 'safety', status: 'fail', label: 'Misleading link text' }] }), 'Misleading link text. Check the address before you sign in or pay.');
  assert.equal(summaryFor({ ...base, score: 40, critical: ['Imitates paypal.com'] }), "Imitates paypal.com. Don't sign in, pay or download anything here.");
  assert.match(summaryFor({ score: null }), /Reload the page/);
});

test('a failed Safety check means at least "Be careful", even with a high score', () => {
  const sections = (status) => [{ group: 'safety', checks: [{ status }] }, { group: 'setup', checks: [{ status: 'fail' }] }];
  assert.equal(verdictForReport({ score: 88, sections: sections('fail') }).key, 'caution');
  assert.equal(verdictForReport({ score: 88, sections: sections('warn') }).key, 'safe', 'a warning alone stays Safe');
  assert.equal(verdictForReport({ score: 40, sections: sections('pass') }).key, 'danger');
});
