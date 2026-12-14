import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCookies } from '../src/lib/cookies.js';
import { analyzeTrackers } from '../src/lib/trackers.js';
import { analyzeForms, analyzeLinks, analyzeMixedContent } from '../src/lib/page-checks.js';

const byId = (checks) => Object.fromEntries(checks.map((c) => [c.id, c]));

test('cookies: insecure / JS-readable session cookie fails', () => {
  const c = byId(analyzeCookies([
    { name: 'sessionid', secure: false, httpOnly: false, sameSite: 'no_restriction' },
    { name: 'theme', secure: true, httpOnly: false, sameSite: 'lax' },
  ], 'https://example.com'));
  assert.equal(c['cookie-secure'].status, 'fail');
  assert.equal(c['cookie-httponly'].status, 'fail');
  assert.equal(c['cookie-samesite'].status, 'warn');
  assert.doesNotMatch(JSON.stringify(c), /theme.*secure/i);
});

test('cookies: csrf token is not treated as a session cookie', () => {
  const c = byId(analyzeCookies([{ name: 'csrftoken', secure: true, httpOnly: false, sameSite: 'lax' }], 'https://example.com'));
  assert.equal(c['cookie-httponly'].status, 'info');
});

test('cookies: none set passes', () => {
  assert.equal(analyzeCookies([], 'https://example.com')[0].status, 'pass');
});

test('trackers: categorises and flags session recording', () => {
  const c = byId(analyzeTrackers({ 'hotjar.com': 3, 'google-analytics.com': 2, 'jsdelivr.net': 1, 'random-cdn.net': 1 }));
  assert.equal(c.trackers.status, 'warn');
  assert.match(c.trackers.detail, /Hotjar/);
  assert.equal(c['session-recording'].status, 'fail');
  assert.match(c['third-parties'].label, /\(4\)/);
});

test('trackers: CDNs alone are not trackers', () => {
  assert.equal(byId(analyzeTrackers({ 'jsdelivr.net': 4, 'gstatic.com': 2 })).trackers.status, 'pass');
});


test('forms: password on HTTP is critical', () => {
  const c = analyzeForms({ passwordFields: 1, forms: [] }, 'http://example.com');
  assert.equal(c[0].id, 'password-http');
  assert.equal(c[0].critical, true);
});

test('forms: cross-site password form warns', () => {
  const c = analyzeForms({ passwordFields: 1, forms: [{ actionHost: 'collect.evil.xyz', crossSite: true, insecure: false, hasPassword: true }] }, 'https://example.com');
  assert.equal(c[0].status, 'warn');
  assert.match(c[0].detail, /collect\.evil\.xyz/);
});

test('links: mismatches fail and include examples', () => {
  const c = byId(analyzeLinks({ links: { total: 10, counts: { mismatch: 1, javascript: 2 }, mismatched: [{ text: 'paypal.com', host: 'evil.xyz' }] } }));
  assert.equal(c['link-mismatch'].status, 'fail');
  assert.match(c['link-mismatch'].detail, /"paypal\.com" → evil\.xyz/);
  assert.equal(c['link-javascript'].status, 'info');
  assert.equal(c['links-scanned'].status, 'info');
});

test('links: clean page passes', () => {
  const c = analyzeLinks({ links: { total: 50, counts: {} } });
  assert.deepEqual(c.map((x) => x.status), ['pass']);
});

test('mixed content', () => {
  assert.equal(analyzeMixedContent({ mixedContent: { count: 2, examples: ['http://a/b.js'] } }, 'https://x.com')[0].status, 'warn');
  assert.equal(analyzeMixedContent({ mixedContent: { count: 0 } }, 'https://x.com')[0].status, 'pass');
});

test('cookieRemovalUrl targets the cookie\'s own scheme, host and path', async () => {
  const { cookieRemovalUrl } = await import('../src/lib/cookies.js');
  assert.equal(cookieRemovalUrl({ domain: '.example.com', path: '/', secure: true }), 'https://example.com/');
  assert.equal(cookieRemovalUrl({ domain: 'shop.example.com', path: '/cart', secure: false }), 'http://shop.example.com/cart');
  assert.equal(cookieRemovalUrl({ domain: 'example.com', path: '' }), 'http://example.com/');
});
