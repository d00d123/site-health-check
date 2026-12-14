import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { TRACKING_PARAMS, SIGNATURE_PARAMS, buildTrackingRules } from '../src/lib/tracking-params.js';
import { isForcedRedirect, SETTLE_MS } from '../src/lib/redirects.js';

// ---- Tracking codes -------------------------------------------------------------
test('the shipped rule file matches the tracking-code list (run scripts/build-rules.mjs)', () => {
  const shipped = JSON.parse(readFileSync(new URL('../src/rules/tracking-params.json', import.meta.url), 'utf8'));
  assert.deepEqual(shipped, buildTrackingRules());
});

test('each code has a ?code= and &code= rule, all removing every code', () => {
  const rules = buildTrackingRules().filter((r) => r.action.type === 'redirect');
  assert.equal(rules.length, TRACKING_PARAMS.length * 2);
  const all = buildTrackingRules();
  assert.equal(new Set(all.map((r) => r.id)).size, all.length, 'unique ids across all rules');
  for (const p of TRACKING_PARAMS) {
    assert.ok(rules.some((r) => r.condition.urlFilter === `?${p}=`), `?${p}=`);
    assert.ok(rules.some((r) => r.condition.urlFilter === `&${p}=`), `&${p}=`);
  }
  for (const r of rules) {
    assert.deepEqual(r.action.redirect.transform.queryTransform.removeParams, TRACKING_PARAMS);
    assert.ok(!/[*|^]/.test(r.condition.urlFilter), 'no special urlFilter characters');
  }
});

test('signed links are protected by higher-priority allow rules', () => {
  const allow = buildTrackingRules().filter((r) => r.action.type === 'allow');
  assert.equal(allow.length, SIGNATURE_PARAMS.length * 2);
  const stripPriority = Math.max(...buildTrackingRules().filter((r) => r.action.type === 'redirect').map((r) => r.priority));
  for (const r of allow) assert.ok(r.priority > stripPriority);
  assert.ok(allow.some((r) => r.condition.urlFilter === '&sig='));
  assert.ok(allow.some((r) => r.condition.urlFilter === '?x-amz-signature='));
});


// ---- Forced redirects -------------------------------------------------------------
const base = { fromUrl: 'https://news.example/story', toUrl: 'https://prize-winner.example/claim', initiator: 'https://news.example', committedAt: 0, now: 10_000, lastActivity: null };

test('a page redirecting you elsewhere after a while, with no click, is forced', () => {
  assert.equal(isForcedRedirect(base).forced, true);
});

test('normal navigations are not forced redirects', () => {
  const cases = {
    'user clicked recently': { lastActivity: 9_000 },
    'instant hand-off (shortener)': { committedAt: 10_000 - (SETTLE_MS - 1) },
    'same site': { toUrl: 'https://www.news.example/next' },
    'typed URL or bookmark (no initiator)': { initiator: undefined },
    'extension page': { initiator: 'chrome-extension://abc' },
    'auto-submitted form': { method: 'POST' },
    'sign-in provider': { toUrl: 'https://accounts.google.com/o/oauth2', expected: ['google.com'] },
  };
  for (const [name, patch] of Object.entries(cases)) {
    assert.equal(isForcedRedirect({ ...base, ...patch }).forced, false, name);
  }
});

// ---- Pop-unders (pure helper inside the MAIN-world script) ---------------------------
const ctx = {};
for (const f of ['../src/content/psl-main.js', '../src/content/main-world.js']) { // same order as the manifest
  vm.runInNewContext(readFileSync(new URL(f, import.meta.url), 'utf8'), { globalThis: ctx, URL });
}
const { shouldBlockPopup } = ctx.__shcSpamMainHelpers;

test('pop-ups from clicks on plain content are blocked; real buttons and sign-in pop-ups are not', () => {
  const now = 5_000;
  const plain = { t: 4_900, interactive: false };
  const button = { t: 4_900, interactive: true };
  assert.equal(shouldBlockPopup({ url: 'https://ads.example/pop', pageHost: 'news.example', gesture: plain, now }), true);
  assert.equal(shouldBlockPopup({ url: 'https://ads.example/pop', pageHost: 'news.example', gesture: null, now }), true);
  assert.equal(shouldBlockPopup({ url: 'https://partner.example/', pageHost: 'news.example', gesture: button, now }), false);
  assert.equal(shouldBlockPopup({ url: 'https://news.example/print', pageHost: 'www.news.example', gesture: plain, now }), false, 'same site');
  assert.equal(shouldBlockPopup({ url: 'https://accounts.google.com/signin', pageHost: 'news.example', gesture: plain, now }), false, 'sign-in');
  assert.equal(shouldBlockPopup({ url: 'about:blank', pageHost: 'news.example', gesture: null, now }), false);
  assert.equal(shouldBlockPopup({ url: 'https://ads.example/pop', pageHost: 'news.example', gesture: { t: 1_000, interactive: true }, now }), true, 'old click');
});
