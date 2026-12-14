import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  assessExtension, auditExtensions, summarize, hostAccess, parseHostPattern, shouldSkip, largestIcon, detailsUrl,
} from '../src/lib/ext-audit.js';

const STORE = 'https://clients2.google.com/service/update2/crx';
const ids = (r) => r.reasons.map((x) => x.id);

// Realistic chrome.management.ExtensionInfo fixtures.
const adBlocker = {
  id: 'ddkjiahejlhfcafbddmgiahcphecmpfh', name: 'uBlock Origin Lite', version: '2025.1110.1551', type: 'extension',
  enabled: true, mayDisable: true, installType: 'normal', updateUrl: STORE, offlineEnabled: false,
  permissions: ['activeTab', 'declarativeNetRequest', 'scripting', 'storage', 'webRequest'],
  hostPermissions: ['<all_urls>'],
  icons: [{ size: 16, url: 'chrome://extension-icon/ddk/16/0' }, { size: 128, url: 'chrome://extension-icon/ddk/128/0' }, { size: 48, url: 'chrome://extension-icon/ddk/48/0' }],
};
const passwordManager = {
  id: 'aeblfdkhhhdcdjpifhhbdiojplfjncoa', name: '1Password – Password Manager', version: '8.11.16.4', type: 'extension',
  enabled: true, mayDisable: true, installType: 'normal', updateUrl: STORE,
  permissions: ['contextMenus', 'nativeMessaging', 'storage', 'tabs', 'idle', 'scripting', 'webNavigation', 'privacy', 'clipboardWrite', 'offscreen'],
  hostPermissions: ['<all_urls>'],
};
const coupon = {
  id: 'kmhgjfpbcoeddaljkfbbnlbiahkahmkn', name: 'Super Coupon Saver', version: '3.2.1', type: 'extension',
  enabled: true, mayDisable: true, installType: 'sideload', updateUrl: 'https://cdn.coupon-saver-deals.top/update.xml',
  permissions: ['cookies', 'webRequest', 'management', 'storage', 'tabs'],
  hostPermissions: ['*://*/*'],
};
const theme = {
  id: 'iiihdbnfgjgdojjjbgefnjfkkcimjepi', name: 'Midnight Theme', version: '1.0', type: 'theme',
  enabled: true, mayDisable: true, installType: 'normal', updateUrl: STORE, permissions: [], hostPermissions: [],
};
const newTab = {
  id: 'laookkfknpbbblfpciffpaejjkokdgca', name: 'Momentum', version: '2.31.6', type: 'extension',
  enabled: true, mayDisable: true, installType: 'normal', updateUrl: STORE,
  permissions: ['storage', 'unlimitedStorage', 'alarms'], hostPermissions: [],
};

test('host patterns: all-sites variants vs. specific sites', () => {
  for (const p of ['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', '*://*/', 'https://*:8080/*']) {
    assert.equal(parseHostPattern(p)?.all, true, p);
  }
  assert.deepEqual(parseHostPattern('https://*.google.com/*'), { host: 'google.com' });
  assert.equal(parseHostPattern('file:///*'), null);
  assert.equal(parseHostPattern('ws://*/*'), null);
  assert.deepEqual(hostAccess(['https://mail.google.com/*', '*://*.github.com/*', 'https://mail.google.com/x']),
    { all: false, hosts: ['mail.google.com', 'github.com'] });
});

test('ad blocker: broad access, but medium (no cookies, from the store)', () => {
  const r = assessExtension(adBlocker);
  assert.equal(r.level, 'medium');
  assert.deepEqual(ids(r).sort(), ['all-sites', 'blocking-rules', 'scripting', 'web-request'].sort());
  assert.ok(!ids(r).includes('session-hijack'));
  assert.equal(r.name, 'uBlock Origin Lite');
});

test('password manager: high (reads every site) but not an account-stealing combo', () => {
  const r = assessExtension(passwordManager);
  assert.equal(r.level, 'high');
  assert.ok(ids(r).includes('all-sites'));
  assert.ok(ids(r).includes('native-messaging'));
  assert.ok(ids(r).includes('tabs'));
  assert.match(r.reasons.find((x) => x.id === 'tabs').label, /tab to tab/);
  assert.ok(!ids(r).includes('session-hijack'));
  assert.ok(!ids(r).includes('off-store-updates'));
});

test('sideloaded coupon extension: high with session-hijack combo and source warnings', () => {
  const r = assessExtension(coupon);
  assert.equal(r.level, 'high');
  assert.equal(r.score, 100);
  for (const id of ['all-sites', 'cookies', 'web-request', 'management', 'session-hijack', 'sideloaded', 'off-store-updates', 'unknown-controller']) {
    assert.ok(ids(r).includes(id), id);
  }
  assert.match(r.reasons.find((x) => x.id === 'off-store-updates').detail, /cdn\.coupon-saver-deals\.top/);
  assert.match(r.reasons.find((x) => x.id === 'cookies').label, /every site/);
  // Most serious reasons first
  assert.ok(r.reasons[0].points >= r.reasons.at(-1).points);
});

test('simple new-tab extension: low, nothing to report', () => {
  const r = assessExtension(newTab);
  assert.equal(r.level, 'low');
  assert.equal(r.score, 0);
  assert.deepEqual(r.reasons, []);
});

test('debugger alone forces high; DNR without host access is not mentioned', () => {
  assert.equal(assessExtension({ id: 'x', permissions: ['debugger'] }).level, 'high');
  const dnr = assessExtension({ id: 'y', permissions: ['declarativeNetRequest'] });
  assert.equal(dnr.level, 'low');
  assert.ok(!ids(dnr).includes('blocking-rules'));
});

test('developer-mode extension with all-sites is high; its update URL is not flagged', () => {
  const r = assessExtension({ id: 'dev', name: 'My tool', installType: 'development', hostPermissions: ['<all_urls>'], updateUrl: 'http://localhost/u.xml' });
  assert.equal(r.level, 'high');
  assert.ok(ids(r).includes('developer-mode'));
  assert.ok(!ids(r).includes('off-store-updates'));
});

test('a few specific sites is a small reason, listing the sites', () => {
  const r = assessExtension({ id: 'gh', permissions: ['storage'], hostPermissions: ['https://github.com/*', 'https://gist.github.com/*'] });
  assert.equal(r.level, 'low');
  const site = r.reasons.find((x) => x.id === 'some-sites');
  assert.match(site.label, /2 websites/);
  assert.match(site.detail, /github\.com, gist\.github\.com/);
});

test('notes: policy-installed, disabled and recently installed add no points', () => {
  const now = Date.UTC(2026, 10, 21);
  const r = assessExtension({ ...newTab, installType: 'admin', mayDisable: false, enabled: false, installedAt: now - 3600_000 }, now);
  assert.deepEqual(ids(r).sort(), ['disabled', 'managed', 'recent']);
  assert.equal(r.score, 0);
  assert.equal(r.level, 'low');
  // A disabled risky extension keeps its level: it can be switched back on.
  assert.equal(assessExtension({ ...coupon, enabled: false }).level, 'high');
});

test('auditExtensions skips themes and ourselves, sorts riskiest first; summarize counts', () => {
  const self = { id: 'selfid', name: 'Site Health Check', type: 'extension', permissions: ['cookies', 'webRequest'], hostPermissions: ['<all_urls>'] };
  const list = auditExtensions([newTab, theme, adBlocker, self, coupon, passwordManager], { selfId: 'selfid' });
  assert.deepEqual(list.map((a) => a.name), ['Super Coupon Saver', '1Password – Password Manager', 'uBlock Origin Lite', 'Momentum']);
  assert.equal(list[0].info, coupon);
  assert.deepEqual(summarize(list), { high: 2, medium: 1, low: 1, total: 4 });
  assert.deepEqual(summarize([]), { high: 0, medium: 0, low: 0, total: 0 });
  assert.equal(shouldSkip(theme), true);
  assert.equal(shouldSkip(null), true);
  assert.equal(shouldSkip(newTab, 'selfid'), false);
});

test('largestIcon and detailsUrl', () => {
  assert.equal(largestIcon(adBlocker.icons), 'chrome://extension-icon/ddk/128/0');
  assert.equal(largestIcon(undefined), null);
  assert.equal(largestIcon([]), null);
  assert.equal(detailsUrl('abc'), 'chrome://extensions/?id=abc');
  assert.equal(detailsUrl('{a b}@x', { firefox: true }), 'about:addons');
});

test('garbage input does not throw', () => {
  const r = assessExtension({ permissions: 'cookies', hostPermissions: [null, 42, 'nonsense'] });
  assert.equal(r.level, 'low');
  assert.equal(r.name, 'Unknown extension');
});
