import { test } from 'node:test';
import assert from 'node:assert/strict';
import { domainToUnicode } from 'node:url';
import {
  registrableDomain, punycodeDecode, toUnicodeHost, skeleton, findLookalike, analyzeDomain, blockReasons,
} from '../src/lib/domain.js';

test('blockReasons: only impersonation-level failures trigger the block page', () => {
  assert.equal(blockReasons('https://paypal.com.secure-login.invalid/').length, 1);
  assert.equal(blockReasons('https://xn--80ak6aa92e.invalid/').length, 1);
  assert.equal(blockReasons('https://paypall.com/').length, 1); // typosquat
  assert.equal(blockReasons('https://secure-paypal-login.com/').length, 0); // only a warning
  assert.equal(blockReasons('https://www.paypal.com/').length, 0);
  assert.equal(blockReasons('http://localhost:8765/').length, 0);
});

test('registrableDomain', () => {
  assert.equal(registrableDomain('www.example.com'), 'example.com');
  assert.equal(registrableDomain('a.b.c.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('user.github.io'), 'user.github.io');
  assert.equal(registrableDomain('example.com'), 'example.com');
  assert.equal(registrableDomain('192.168.1.1'), '192.168.1.1');
});

test('punycode decoder matches Node\'s built-in IDNA conversion', () => {
  for (const host of ['xn--80ak6aa92e.com', 'xn--pple-43d.com', 'xn--mnchen-3ya.de', 'xn--bcher-kva.example', 'xn--n3h.com']) {
    assert.equal(toUnicodeHost(host), domainToUnicode(host), host);
  }
  assert.throws(() => punycodeDecode('!!!'));
});

test('skeleton collapses homoglyphs', () => {
  assert.equal(skeleton('paypa1'), 'paypal');
  assert.equal(skeleton('pаypal'), 'paypal'); // Cyrillic а
  assert.equal(skeleton('g00gle'), 'google');
  assert.equal(skeleton('rnicrosoft'), 'microsoft');
});

test('findLookalike flags phishing patterns', () => {
  assert.equal(findLookalike('paypa1.com')?.reason, 'homoglyph');
  assert.equal(findLookalike('xn--80ak6aa92e.com')?.brand, 'apple');
  assert.equal(findLookalike('paypall.com')?.reason, 'typo');
  assert.equal(findLookalike('amazom.com')?.reason, 'typo');
  assert.equal(findLookalike('secure-paypal-login.com')?.reason, 'brand-in-host');
  assert.equal(findLookalike('paypal.com.account-verify.xyz')?.reason, 'official-in-host');
  assert.equal(findLookalike('paypal.xyz')?.reason, 'same-name');
});

test('findLookalike ignores official and unrelated domains', () => {
  for (const host of ['paypal.com', 'www.google.com', 'mail.google.com', 'googleusercontent.com', 'example.com',
    'wikipedia.org', 'livestream.com', 'targetpractice.org', 'gitlab.io']) {
    assert.equal(findLookalike(host), null, host);
  }
});

test('analyzeDomain: "@" trick is critical', () => {
  const checks = analyzeDomain('https://paypal.com@evil.xyz/login');
  const c = checks.find((x) => x.id === 'url-userinfo');
  assert.equal(c.status, 'fail');
  assert.equal(c.critical, true);
});

test('analyzeDomain: homoglyph is a critical fail, official domain passes', () => {
  const bad = analyzeDomain('https://xn--80ak6aa92e.com/').find((c) => c.id === 'lookalike');
  assert.equal(bad.status, 'fail');
  assert.equal(bad.critical, true);
  const good = analyzeDomain('https://www.paypal.com/').find((c) => c.id === 'lookalike');
  assert.equal(good.status, 'pass');
});

test('analyzeDomain: regional brand site is informational only', () => {
  const c = analyzeDomain('https://www.google.de/').find((x) => x.id === 'lookalike');
  assert.equal(c.status, 'info');
});

test('typos block on generic endings, but only warn on unrelated country endings', async () => {
  const { blockReasons: br, analyzeDomain: ad } = await import('../src/lib/domain.js');
  for (const h of ['paypall.com', 'paypall.net', 'paypall.co', 'metamas.com']) assert.equal(br(`https://${h}/`).length, 1, h);
  for (const h of ['paypay.ne.jp', 'telegra.ph']) {
    assert.equal(br(`https://${h}/`).length, 0, h);
    assert.equal(ad(`https://${h}/`).find((c) => c.id === 'lookalike').status, 'warn', h);
  }
});

// ---- Calibration from the detection evaluation (eval/RESULTS.md) ----------------
import { fatFingerTypo } from '../src/lib/domain.js';
const lookalikeStatus = (host) => analyzeDomain(`https://${host}/`).find((c) => c.id === 'lookalike').status;

test('fat-finger typos block; a far-away key (a different word) only warns', () => {
  assert.ok(fatFingerTypo('gogle', 'google')); // dropped letter
  assert.ok(fatFingerTypo('paypall', 'paypal')); // extra letter
  assert.ok(fatFingerTypo('goohle', 'google')); // h is next to g
  assert.ok(!fatFingerTypo('twister', 'twitter')); // s is nowhere near t
  assert.equal(lookalikeStatus('goohle.com'), 'fail');
  assert.equal(lookalikeStatus('paypall.com'), 'fail');
  assert.equal(lookalikeStatus('twister.porn'), 'warn');
  assert.equal(blockReasons('https://twister.porn/').length, 0);
});

test('a brand fused into a longer word warns on free hosts and high-abuse endings only', () => {
  assert.equal(lookalikeStatus('binancelivetrade.blogspot.com'), 'warn');
  assert.equal(lookalikeStatus('robloxfreebux.netlify.app'), 'warn');
  assert.equal(lookalikeStatus('coinbaseverify.vip'), 'warn');
  // companies fuse their own names into service domains
  assert.equal(lookalikeStatus('googletagmanager.com'), 'pass');
  assert.equal(lookalikeStatus('amazonvideo.com'), 'pass');
  // short or ordinary names never count
  assert.equal(lookalikeStatus('purchase.blogspot.com'), 'pass');
});

test('a brand name on a country ending warns unless the brand runs regional sites', () => {
  assert.equal(lookalikeStatus('roblox.com.pt'), 'warn');
  assert.equal(lookalikeStatus('roblox.ss'), 'warn');
  assert.equal(lookalikeStatus('google.com.br'), 'info');
  assert.equal(lookalikeStatus('amazon.co.jp'), 'info');
  assert.equal(lookalikeStatus('walmart.com.mx'), 'info');
});

test('brand top-level domains and verified first-party domains are official', () => {
  for (const host of ['cloud.microsoft', 'safety.google', 'edge.apple', 's-microsoft.com', 'wal-mart.com', 'google-analytics.com', 'youtube-nocookie.com']) {
    assert.equal(lookalikeStatus(host), 'pass', host);
  }
  // a brand TLD doesn't make other brands' names official
  assert.equal(blockReasons('https://paypal.com.secure-login.xyz/').length, 1);
});
