import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareVersions, findVulnerabilities, analyzeLibraries, analyzeSecrets, analyzeSri } from '../src/lib/code-checks.js';

test('compareVersions', () => {
  assert.ok(compareVersions('3.4.1', '3.5.0') < 0);
  assert.ok(compareVersions('3.10.0', '3.5.0') > 0);
  assert.equal(compareVersions('4.17.21', '4.17.21'), 0);
  assert.ok(compareVersions('2.29.4-beta', '2.29.4') === 0);
});

test('vulnerable library versions are flagged, current ones are not', () => {
  const v = findVulnerabilities([
    { name: 'jQuery', version: '1.12.4' },
    { name: 'jQuery', version: '3.7.1' },
    { name: 'Bootstrap', version: '4.1.0' },
    { name: 'Bootstrap', version: '3.4.1' },
    { name: 'Bootstrap', version: '5.3.0' },
    { name: 'AngularJS', version: '1.8.3' },
    { name: 'Vue', version: '2.6.0' },
  ]);
  assert.deepEqual(v.map((x) => `${x.name} ${x.version}`), ['jQuery 1.12.4', 'Bootstrap 4.1.0', 'AngularJS 1.8.3']);
});

test('analyzeLibraries statuses', () => {
  assert.equal(analyzeLibraries(null)[0].status, 'unknown');
  assert.equal(analyzeLibraries([])[0].status, 'pass');
  assert.equal(analyzeLibraries([{ name: 'jQuery', version: '3.7.1' }])[0].status, 'pass');
  assert.equal(analyzeLibraries([{ name: 'AngularJS', version: '1.8.3' }])[0].status, 'warn'); // EOL only
  const fail = analyzeLibraries([{ name: 'Lodash', version: '4.17.15' }])[0];
  assert.equal(fail.status, 'fail');
  assert.match(fail.detail, /Fixed in 4\.17\.21/);
});

test('secrets: real secrets fail, public Google keys are info', () => {
  const real = analyzeSecrets({ code: { secrets: [{ type: 'AWS access key', preview: 'AKIA…', public: false }] } })[0];
  assert.equal(real.status, 'fail');
  assert.match(real.detail, /AKIA…/);
  assert.equal(analyzeSecrets({ code: { secrets: [{ type: 'Google API key', preview: 'AIza…', public: true }] } })[0].status, 'info');
  assert.equal(analyzeSecrets({ code: { secrets: [] } })[0].status, 'pass');
  assert.equal(analyzeSecrets({})[0].status, 'unknown');
});

test('SRI on CDN scripts', () => {
  assert.equal(analyzeSri({ code: { cdnScripts: 0 } })[0].status, 'pass');
  assert.equal(analyzeSri({ code: { cdnScripts: 2, missingSri: 0 } })[0].status, 'pass');
  const warn = analyzeSri({ code: { cdnScripts: 2, missingSri: 1, sriExamples: ['unpkg.com'] } })[0];
  assert.equal(warn.status, 'warn');
  assert.match(warn.detail, /unpkg\.com/);
});
