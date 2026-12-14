import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { toFirefoxManifest, GECKO_ID, MIN_FIREFOX } from '../scripts/manifest-firefox.mjs';
import { shouldCopy, manifestFiles } from '../scripts/build.mjs';

const chrome = JSON.parse(readFileSync(new URL('../manifest.json', import.meta.url), 'utf8'));

test('background service worker becomes a module event page', () => {
  const ff = toFirefoxManifest(chrome);
  assert.deepEqual(ff.background, { scripts: [chrome.background.service_worker], type: 'module' });
  assert.equal(ff.background.service_worker, undefined);
});

test('gecko settings: id, min version, data collection', () => {
  const { gecko } = toFirefoxManifest(chrome).browser_specific_settings;
  assert.equal(gecko.id, GECKO_ID);
  assert.equal(gecko.id, 'site-health-check@example.com');
  assert.equal(gecko.strict_min_version, MIN_FIREFOX);
  assert.equal(gecko.strict_min_version, '128.0'); // content scripts with world: "MAIN"
  assert.deepEqual(gecko.data_collection_permissions.required, ['none']);
  assert.ok(gecko.data_collection_permissions.optional.includes('browsingActivity')); // opt-in domain age
  assert.match(gecko.id, /^[a-zA-Z0-9-._]*@[a-zA-Z0-9-._]+$/);
});

test('Chrome-only keys and permissions are removed; everything else is kept', () => {
  const input = {
    ...chrome,
    minimum_chrome_version: '111',
    key: 'MIIB...',
    update_url: 'https://clients2.google.com/service/update2/crx',
    side_panel: { default_path: 'x.html' },
    incognito: 'split',
    permissions: [...chrome.permissions, 'offscreen', 'sidePanel', 'background'],
    optional_permissions: ['tabGroups'],
    web_accessible_resources: [{ resources: ['a.html'], matches: ['<all_urls>'], use_dynamic_url: true }],
  };
  const ff = toFirefoxManifest(input);
  for (const k of ['minimum_chrome_version', 'key', 'update_url', 'side_panel', 'incognito', 'optional_permissions']) {
    assert.equal(ff[k], undefined, k);
  }
  assert.deepEqual(ff.permissions, chrome.permissions);
  assert.deepEqual(ff.web_accessible_resources, [{ resources: ['a.html'], matches: ['<all_urls>'] }]);
  assert.deepEqual(ff.host_permissions, chrome.host_permissions);
  assert.deepEqual(ff.content_scripts, chrome.content_scripts); // world: "MAIN" is fine on 128+
  assert.deepEqual(ff.action, chrome.action);
  assert.equal(ff.manifest_version, 3);
  assert.equal(ff.version, chrome.version);
});

test('does not mutate the input and keeps existing gecko settings', () => {
  const before = JSON.stringify(chrome);
  toFirefoxManifest(chrome);
  assert.equal(JSON.stringify(chrome), before);

  const ff = toFirefoxManifest({
    manifest_version: 3, name: 'x', version: '1',
    background: { scripts: ['bg.js'] },
    browser_specific_settings: { gecko: { update_url: 'https://example.com/u.json' }, gecko_android: {} },
  }, { id: '@custom', minVersion: '140.0', dataCollection: null });
  assert.deepEqual(ff.background, { scripts: ['bg.js'] });
  assert.deepEqual(ff.browser_specific_settings, {
    gecko: { update_url: 'https://example.com/u.json', id: '@custom', strict_min_version: '140.0' },
    gecko_android: {},
  });
});

test('build filter skips tests, demo files and OS junk', () => {
  for (const p of ['src/background.js', 'src/popup/popup.html', 'icons/icon16.png', 'src/lib/domain.js']) assert.ok(shouldCopy(p), p);
  for (const p of ['src/.DS_Store', 'src/lib/rdap.test.js', 'src/popup/demo-report.js', 'test', 'src/demo', 'src/x/demo.html']) {
    assert.ok(!shouldCopy(p), p);
  }
});

test('manifestFiles lists every referenced file', () => {
  const files = manifestFiles(toFirefoxManifest(chrome));
  assert.ok(files.includes('src/background.js'));
  assert.ok(files.includes('src/popup/popup.html'));
  assert.ok(files.includes('icons/icon128.png'));
  for (const cs of chrome.content_scripts) for (const js of cs.js) assert.ok(files.includes(js), js);
});
