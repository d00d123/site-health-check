import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { analyzeFormjack, sanitizeFormjack, exfilSeverity } from '../src/lib/formjack-checks.js';
import { buildReport } from '../src/lib/scoring.js';

// The content scripts are classic scripts; outside a page (no `window`) they
// expose their pure helpers on globalThis instead of running.
const load = (files, name) => {
  const sandbox = vm.createContext({ atob, btoa, TextDecoder, TextEncoder, URL });
  for (const file of ['../lib/psl.js'].concat(files)) vm.runInContext(readFileSync(new URL(`../src/content/${file}`, import.meta.url), 'utf8'), sandbox);
  return sandbox[name];
};
const H = load('main-world.js', '__shcFormjackHelpers');
const B = load(['shared.js', 'formjack-core.js', 'formjack.js'], '__shcFormjackBridge'); // formjack.js uses the shared helpers
const plain = (v) => JSON.parse(JSON.stringify(v));

const CARD = '4111 1111 1111 1111';
const fj = (formjack) => analyzeFormjack({ formjack });
const exfil = (over) => ({ destHost: 'evil.example', channel: 'image', fieldKinds: ['card number'], scriptHost: 'shop.example', firstParty: true, where: 'url', ...over });

// ---- fieldKind ------------------------------------------------------------------

test('fieldKind: autocomplete, type and names', () => {
  assert.equal(H.fieldKind({ autocomplete: 'cc-number' }), 'card number');
  assert.equal(H.fieldKind({ autocomplete: 'billing cc-exp-month' }), 'card expiry');
  assert.equal(H.fieldKind({ autocomplete: 'cc-csc' }), 'card security code');
  assert.equal(H.fieldKind({ type: 'password' }), 'password');
  assert.equal(H.fieldKind({ name: 'billingCardNumber' }), 'card number');
  assert.equal(H.fieldKind({ id: 'cc_num' }), 'card number');
  assert.equal(H.fieldKind({ placeholder: '1234 5678 9012 3456' }), 'card number');
  assert.equal(H.fieldKind({ name: 'cvv' }), 'card security code');
  assert.equal(H.fieldKind({ name: 'card-expiry' }), 'card expiry');
  assert.equal(H.fieldKind({ type: 'text', name: 'user_password' }), 'password');
  assert.equal(H.fieldKind({ type: 'email' }), 'email');
  assert.equal(H.fieldKind({ type: 'tel', name: 'mobile' }), 'phone');
});

test('fieldKind: ignores non-sensitive and one-time codes', () => {
  assert.equal(H.fieldKind({ name: 'search' }), null);
  assert.equal(H.fieldKind({ type: 'hidden', name: 'card_number' }), null);
  assert.equal(H.fieldKind({ type: 'checkbox', name: 'remember_password' }), null);
  assert.equal(H.fieldKind({ autocomplete: 'one-time-code' }), null);
  assert.equal(H.fieldKind({ type: 'password', name: 'otp' }), null);
  assert.equal(H.fieldKind({ name: 'experience' }), null);
});

// ---- attribute ------------------------------------------------------------------

test('attribute: picks the script behind a call from Chrome and Firefox stacks', () => {
  const chrome = `Error
    at noteListener (chrome-extension://abc/src/content/main-world.js:10:5)
    at HTMLInputElement.addEventListener (chrome-extension://abc/src/content/main-world.js:20:3)
    at hook (https://cdn.evil.example/s.js:1:200)
    at https://shop.example/checkout:30:9`;
  assert.deepEqual(plain(H.attribute(chrome, 'shop.example')), { scriptHost: 'cdn.evil.example', firstParty: false });
  const firefox = 'hook@https://www.shop.example/app.js:3:4\n@https://shop.example/checkout:1:1\n';
  assert.deepEqual(plain(H.attribute(firefox, 'shop.example')), { scriptHost: 'www.shop.example', firstParty: true });
});

test('attribute: CDN libraries are neutral, a third party behind first-party code still counts', () => {
  const viaCdn = '    at on (https://code.jquery.com/jquery.min.js:2:1)\n    at init (https://shop.example/app.js:5:1)';
  assert.equal(H.attribute(viaCdn, 'shop.example').firstParty, true);
  const cdnOnly = '    at x (https://cdn.jsdelivr.net/npm/thing.js:1:1)';
  assert.deepEqual(plain(H.attribute(cdnOnly, 'shop.example')), { scriptHost: 'cdn.jsdelivr.net', firstParty: false });
  const hidden = '    at on (https://shop.example/jquery.js:2:1)\n    at s (https://evil.example/x.js:1:1)';
  assert.deepEqual(plain(H.attribute(hidden, 'shop.example')), { scriptHost: 'evil.example', firstParty: false });
  const blob = '    at x (blob:https://shop.example/0b1c-22:1:1)';
  assert.equal(H.attribute(blob, 'shop.example').firstParty, true);
  assert.equal(H.attribute('    at <anonymous>:1:1', 'shop.example'), null);
});

// ---- findValues -----------------------------------------------------------------

test('findValues: raw, URL-encoded, base64 and digits-only card numbers', () => {
  const vals = [{ kind: 'card number', value: CARD }, { kind: 'card security code', value: '737' }, { kind: 'password', value: 'hunter22' }];
  assert.deepEqual(plain(H.findValues('https://x.example/c?n=4111111111111111', vals)), ['card number']);
  assert.deepEqual(plain(H.findValues('https://x.example/c?n=4111%201111%201111%201111&cvv=737', vals)).sort(), ['card number', 'card security code']);
  const b64 = Buffer.from(JSON.stringify({ c: CARD, p: 'hunter22' })).toString('base64');
  assert.deepEqual(plain(H.findValues(`d=${encodeURIComponent(b64)}`, vals)).sort(), ['card number', 'password']);
  assert.deepEqual(plain(H.findValues(`p=${Buffer.from('hunter22').toString('base64')}`, vals)), ['password']);
});

test('findValues: no false matches for short or unrelated values', () => {
  const vals = [{ kind: 'card security code', value: '123' }, { kind: 'password', value: 'abc' }, { kind: 'card number', value: '4111' }];
  assert.deepEqual(plain(H.findValues('https://x.example/p?id=123&q=abc&n=4111', vals)), []);
  assert.deepEqual(plain(H.findValues('ts=1700000000000', [{ kind: 'card number', value: CARD }])), []);
  assert.deepEqual(plain(H.findValues('email=JANE%40Example.com', [{ kind: 'email', value: 'jane@example.com' }])), ['email']);
  assert.deepEqual(plain(H.findValues('', [{ kind: 'password', value: 'hunter22' }])), []);
});

// ---- bridge (isolated world) ------------------------------------------------------

test('bridge: sanitize drops junk, first-party listeners and same-site sends', () => {
  const d = B.sanitize({
    sensitiveFields: 3.7, fieldKinds: ['card number', 'evil<b>'],
    listeners: [
      { scriptHost: 'cdn.evil.example', events: ['keyup', 'click'], fieldKinds: ['card number'], scope: 'field', reads: true },
      { scriptHost: 'static.shop.example', events: ['input'], fieldKinds: ['password'], scope: 'field' },
      { scriptHost: '<img src=x>', events: ['input'], fieldKinds: ['password'] },
    ],
    exfil: [
      { destHost: 'evil.example', channel: 'image', fieldKinds: ['card number'], scriptHost: 'shop.example', where: 'url' },
      { destHost: 'api.shop.example', channel: 'fetch', fieldKinds: ['password'] },
      { destHost: 'evil.example', channel: 'carrier-pigeon', fieldKinds: ['password'] },
    ],
  }, 'www.shop.example');
  assert.equal(d.sensitiveFields, 3);
  assert.deepEqual(plain(d.fieldKinds), ['card number']);
  assert.deepEqual(plain(d.listeners), [{ scriptHost: 'cdn.evil.example', events: ['keyup'], fieldKinds: ['card number'], scope: 'field', reads: true }]);
  assert.equal(d.exfil.length, 1);
  assert.equal(d.exfil[0].firstParty, true);
  assert.ok(JSON.stringify(d).length < 4000);
  assert.equal(B.sanitize('junk', 'x.example'), null);
});

test('bridge: banner only for card data or stolen-looking passwords', () => {
  assert.match(B.bannerFor(exfil()).text, /card number field to evil\.example\. This is how card skimmers work/);
  assert.equal(B.bannerFor(exfil({ destHost: 'api.stripe.com' })), null);
  assert.equal(B.bannerFor(exfil({ fieldKinds: ['email'] })), null);
  assert.equal(B.bannerFor(exfil({ fieldKinds: ['password'], channel: 'fetch', where: 'body', firstParty: true })), null);
  assert.ok(B.bannerFor(exfil({ fieldKinds: ['password'], channel: 'fetch', where: 'body', firstParty: false })));
  assert.equal(B.bannerFor(exfil({ fieldKinds: ['password'], destHost: 'tenant.auth0.com' })), null);
});

// ---- analyzeFormjack --------------------------------------------------------------

test('formjack: nothing measured or no sensitive fields returns no checks', () => {
  assert.deepEqual(analyzeFormjack(null), []);
  assert.deepEqual(analyzeFormjack({}), []);
  assert.deepEqual(analyzeFormjack({ formjack: 'junk' }), []);
  assert.deepEqual(fj({ sensitiveFields: 0, fieldKinds: ['email'], listeners: [], exfil: [] }), []);
});

test('formjack: sensitive fields and nothing suspicious passes', () => {
  const [c] = fj({ sensitiveFields: 2, fieldKinds: ['card number', 'card security code'], listeners: [], exfil: [] });
  assert.equal(c.id, 'formjacking');
  assert.equal(c.status, 'pass');
});

test('formjack: card number sent to a third party is a critical fail', () => {
  const [c] = fj({ sensitiveFields: 3, fieldKinds: ['card number'], listeners: [], exfil: [exfil({ scriptHost: 'cdn.evil.example' })] });
  assert.equal(c.id, 'formjacking');
  assert.equal(c.status, 'fail');
  assert.equal(c.critical, true);
  assert.equal(c.penalty, 60);
  assert.match(c.detail, /card number field to evil\.example/);
  assert.match(c.detail, /cdn\.evil\.example/);
});

test('formjack: payment providers and login services are expected recipients', () => {
  assert.equal(fj({ sensitiveFields: 1, exfil: [exfil({ destHost: 'api.stripe.com', channel: 'xhr' })] })[0].status, 'pass');
  assert.equal(fj({ sensitiveFields: 1, exfil: [exfil({ destHost: 'cognito-idp.eu-west-1.amazonaws.com', fieldKinds: ['password'] })] })[0].status, 'pass');
  // A login service is not a payment provider.
  assert.equal(fj({ sensitiveFields: 1, exfil: [exfil({ destHost: 'x.auth0.com' })] })[0].critical, true);
});

test('formjack: password severity depends on how it was sent', () => {
  const pw = (over) => fj({ sensitiveFields: 1, exfil: [exfil({ fieldKinds: ['password'], ...over })] })[0];
  assert.equal(pw({ channel: 'image' }).critical, true);
  assert.equal(pw({ channel: 'fetch', where: 'body', firstParty: false, scriptHost: 'evil.example' }).critical, true);
  const own = pw({ channel: 'fetch', where: 'body', firstParty: true });
  assert.equal(own.status, 'fail');
  assert.equal(own.critical, undefined);
  assert.equal(exfilSeverity(sanitizeFormjack({ exfil: [exfil({ fieldKinds: ['password'], channel: 'xhr', where: 'body' })] }).exfil[0]), 'fail');
});

test('formjack: email or phone only is a non-critical fail', () => {
  const [c] = fj({ sensitiveFields: 0, fieldKinds: ['email'], exfil: [exfil({ fieldKinds: ['email'], channel: 'beacon' })] });
  assert.equal(c.status, 'fail');
  assert.equal(c.critical, undefined);
  // Newsletter tools normally receive emails.
  assert.deepEqual(fj({ fieldKinds: ['email'], exfil: [exfil({ fieldKinds: ['email'], destHost: 'a.klaviyo.com' })] }), []);
});

test('formjack: third-party listeners on card/password fields warn; known tools and page-wide listeners do not', () => {
  const base = { sensitiveFields: 2, fieldKinds: ['card number', 'password'], exfil: [] };
  const warn = fj({ ...base, listeners: [{ scriptHost: 'cdn.evil.example', events: ['keyup'], fieldKinds: ['card number'], scope: 'field', reads: false }] })[0];
  assert.equal(warn.status, 'warn');
  assert.match(warn.detail, /cdn\.evil\.example watches what you type in the card number field/);
  const reads = fj({ ...base, listeners: [{ scriptHost: 'x.example', events: [], fieldKinds: ['password'], scope: 'none', reads: true }] })[0];
  assert.equal(reads.status, 'warn');
  assert.match(reads.detail, /reads/);
  for (const l of [
    { scriptHost: 'js.stripe.com', events: ['input'], fieldKinds: ['card number'], scope: 'field' },
    { scriptHost: 'www.googletagmanager.com', events: ['change'], fieldKinds: ['password'], scope: 'form' },
    { scriptHost: 'static.hotjar.com', events: ['input'], fieldKinds: ['password'], scope: 'page' },
    { scriptHost: 'widget.example', events: ['input'], fieldKinds: ['email'], scope: 'field' },
  ]) assert.equal(fj({ ...base, listeners: [l] })[0].status, 'pass', l.scriptHost);
});

test('formjack: re-validates hosts, kinds and counts', () => {
  const d = sanitizeFormjack({
    sensitiveFields: 1e9,
    listeners: Array.from({ length: 50 }, () => ({ scriptHost: 'a.example', fieldKinds: ['password'], scope: 'field' })),
    exfil: [{ destHost: 'evil example', channel: 'image', fieldKinds: ['card number'] }, { destHost: 'x.example', channel: 'image', fieldKinds: ['ssn'] }],
  });
  assert.equal(d.sensitiveFields, 500);
  assert.equal(d.listeners.length, 10);
  assert.equal(d.exfil.length, 0);
});

test('formjack: critical skimming caps the Safety grade', () => {
  const r = buildReport({
    url: 'https://shop.example/checkout', headers: {}, cookies: [], page: null, thirdParty: {},
    guards: { formjack: { sensitiveFields: 3, fieldKinds: ['card number'], listeners: [], exfil: [exfil()] } },
  });
  const c = r.sections.flatMap((s) => s.checks).find((x) => x.id === 'formjacking');
  assert.equal(c.status, 'fail');
  assert.ok(r.critical.some((l) => /skimmer/i.test(l)));
});
