import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeHeaders, parseCsp, cspWeaknesses } from '../src/lib/headers.js';

const STRONG = {
  'strict-transport-security': 'max-age=63072000; includeSubDomains; preload',
  'content-security-policy': "default-src 'self'; script-src 'self' 'nonce-abc123'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=()',
  server: 'cloudflare',
};

const byId = (checks) => Object.fromEntries(checks.map((c) => [c.id, c]));

test('strong headers all pass', () => {
  const checks = analyzeHeaders(STRONG, 'https://example.com/');
  for (const c of checks) assert.equal(c.status, 'pass', `${c.id}: ${c.detail}`);
});

test('missing headers are flagged', () => {
  const c = byId(analyzeHeaders({}, 'https://example.com/'));
  assert.equal(c.hsts.status, 'fail');
  assert.equal(c.csp.status, 'fail');
  assert.equal(c.clickjacking.status, 'warn');
  assert.equal(c.nosniff.status, 'warn');
  assert.ok(c.csp.fix);
});

test('plain HTTP caps Safety at C (except localhost)', () => {
  assert.equal(byId(analyzeHeaders({}, 'http://example.com/')).https.safetyCap, 74);
  assert.equal(byId(analyzeHeaders({}, 'http://localhost:3000/')).https.status, 'info');
});

test('CSP weaknesses', () => {
  assert.equal(cspWeaknesses(parseCsp("script-src 'self' 'unsafe-inline'")).length, 1);
  assert.equal(cspWeaknesses(parseCsp("script-src 'self' 'unsafe-inline' 'nonce-xyz'")).length, 0, 'nonce neutralizes unsafe-inline');
  assert.equal(cspWeaknesses(parseCsp("default-src *")).length, 1);
  assert.equal(cspWeaknesses(parseCsp("img-src 'self'")).length, 1, 'no script restriction at all');
});

test('version disclosure', () => {
  const c = byId(analyzeHeaders({ ...STRONG, server: 'Apache/2.4.1', 'x-powered-by': 'PHP/7.2' }, 'https://example.com/'));
  assert.equal(c.disclosure.status, 'warn');
  assert.match(c.disclosure.detail, /PHP\/7\.2/);
});

test('null headers produce an unknown check', () => {
  assert.equal(analyzeHeaders(null, 'https://example.com/')[0].status, 'unknown');
});
