import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseRegistrationDate, domainAgeCheck, describeAge, isLookupCandidate, checkFromCache, rdapUrl,
  RDAP_TTL_MS, RDAP_ERROR_TTL_MS, RDAP_MISSING_TTL_MS,
} from '../src/lib/rdap.js';
import { penaltyOf } from '../src/lib/scoring.js';

// Trimmed from real responses (Verisign for .com, Nominet for .uk), November 2026.
const VERISIGN_EXAMPLE_COM = {
  objectClassName: 'domain',
  handle: '2336799_DOMAIN_COM-VRSN',
  ldhName: 'EXAMPLE.COM',
  status: ['client delete prohibited', 'client transfer prohibited', 'client update prohibited'],
  events: [
    { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
    { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
    { eventAction: 'last changed', eventDate: '2026-08-14T08:01:43Z' },
    { eventAction: 'last update of RDAP database', eventDate: '2026-11-21T19:16:27Z' },
  ],
  rdapConformance: ['rdap_level_0', 'icann_rdap_technical_implementation_guide_1', 'icann_rdap_response_profile_1'],
};

const NOMINET_BBC_CO_UK = {
  objectClassName: 'domain',
  ldhName: 'bbc.co.uk',
  events: [
    { eventAction: 'registration', eventDate: '1994-12-13T03:49:48Z' },
    { eventAction: 'last changed', eventDate: '2025-10-29T03:51:11.009091Z' },
    { eventAction: 'expiration', eventDate: '2034-12-13T03:49:48Z' },
    { eventAction: 'last update of RDAP database', eventDate: '2026-11-21T19:16:57.29Z' },
  ],
};

// rdap.org's answer when a TLD has no RDAP server.
const RDAP_ORG_404 = {
  rdapConformance: ['rdap_level_0'], lang: 'en', errorCode: 404, title: 'No RDAP service is available for this resource',
};

const NOW = new Date('2026-11-21T12:00:00Z');
const daysAgo = (n) => new Date(NOW.getTime() - n * 86400000);

test('parseRegistrationDate reads real registry responses', () => {
  assert.equal(parseRegistrationDate(VERISIGN_EXAMPLE_COM).toISOString(), '1995-08-14T04:00:00.000Z');
  assert.equal(parseRegistrationDate(NOMINET_BBC_CO_UK).toISOString(), '1994-12-13T03:49:48.000Z');
});

test('parseRegistrationDate handles missing and odd data', () => {
  for (const bad of [null, undefined, 'x', 42, {}, [], RDAP_ORG_404, { events: null }, { events: {} },
    { events: [null, 'registration', { eventAction: 'expiration', eventDate: '2030-01-01T00:00:00Z' }] },
    { events: [{ eventAction: 'registration' }] },
    { events: [{ eventAction: 'registration', eventDate: 'not a date' }] },
    { events: [{ eventAction: 'registration', eventDate: '' }] },
    { events: [{ eventAction: 'registration', eventDate: '0001-01-01T00:00:00Z' }] },
    { events: [{ eventAction: ['registration'], eventDate: '2020-01-01T00:00:00Z' }] }]) {
    assert.equal(parseRegistrationDate(bad), null, JSON.stringify(bad));
  }
  // Case/whitespace variations and multiple registration events (earliest wins).
  const odd = { events: [
    { eventAction: ' Registration ', eventDate: '2015-06-01T00:00:00Z' },
    { eventAction: 'registration', eventDate: '2012-03-05' },
  ] };
  assert.equal(parseRegistrationDate(odd).toISOString(), '2012-03-05T00:00:00.000Z');
});

test('domainAgeCheck: brand-new domain fails hard', () => {
  const c = domainAgeCheck(daysAgo(5), NOW, { domain: 'paypa1-secure.com' });
  assert.equal(c.id, 'domain-age');
  assert.equal(c.status, 'fail');
  assert.equal(penaltyOf(c), 35);
  assert.match(c.detail, /paypa1-secure\.com was registered 5 days ago \(November 16, 2026\)/);
  assert.equal(domainAgeCheck(daysAgo(0), NOW).status, 'fail');
  assert.equal(domainAgeCheck(daysAgo(29), NOW).status, 'fail');
});

test('domainAgeCheck: young domain warns', () => {
  assert.equal(domainAgeCheck(daysAgo(30), NOW).status, 'warn');
  const c = domainAgeCheck(daysAgo(100), NOW);
  assert.equal(c.status, 'warn');
  assert.match(c.detail, /3 months ago \(August 2026\)/);
  assert.equal(domainAgeCheck(daysAgo(179), NOW).status, 'warn');
});

test('domainAgeCheck: established domain passes with a friendly date', () => {
  const c = domainAgeCheck('2009-03-10T00:00:00Z', NOW);
  assert.equal(c.status, 'pass');
  assert.equal(c.detail, 'Registered in March 2009, 17 years ago.');
  assert.equal(penaltyOf(c), 0);
  assert.equal(domainAgeCheck(daysAgo(180), NOW).status, 'pass');
  assert.equal(domainAgeCheck(parseRegistrationDate(VERISIGN_EXAMPLE_COM), NOW).detail, 'Registered in August 1995, 31 years ago.');
});

test('domainAgeCheck: unknown or bogus dates are info, not penalized', () => {
  for (const v of [null, undefined, '', 'garbage', NaN, new Date('x'), daysAgo(-30)]) {
    const c = domainAgeCheck(v, NOW);
    assert.equal(c.status, 'info', String(v));
    assert.equal(penaltyOf(c), 0);
  }
  assert.equal(domainAgeCheck(null, NOW, { reason: 'Offline.' }).detail, 'Offline.');
  assert.equal(domainAgeCheck(daysAgo(-0.5), NOW).status, 'fail'); // small clock skew is fine
});

test('describeAge', () => {
  assert.equal(describeAge(daysAgo(0), NOW), 'today');
  assert.equal(describeAge(daysAgo(1), NOW), 'yesterday');
  assert.equal(describeAge(daysAgo(45), NOW), '45 days ago');
  assert.equal(describeAge(new Date('2025-11-21T00:00:00Z'), NOW), '12 months ago');
  assert.equal(describeAge(new Date('2024-11-22T00:00:00Z'), NOW), '23 months ago');
  assert.equal(describeAge(new Date('2024-11-21T00:00:00Z'), NOW), '2 years ago');
});

test('isLookupCandidate skips private and malformed names', () => {
  for (const d of ['example.com', 'bbc.co.uk', 'xn--80ak6aa92e.com', 'user.github.io']) assert.ok(isLookupCandidate(d), d);
  for (const d of ['localhost', 'printer', 'nas.local', 'site.test', 'foo.onion', 'router.lan', 'svc.internal',
    '192.168.1.1', '', null, 'exa mple.com', 'a/b.com', 'x'.repeat(260) + '.com']) {
    assert.ok(!isLookupCandidate(d), String(d));
  }
  assert.equal(rdapUrl('example.com'), 'https://rdap.org/domain/example.com');
});

test('checkFromCache respects per-kind TTLs', () => {
  const at = NOW.getTime();
  const found = { at, kind: 'found', registered: '2009-03-10T00:00:00.000Z' };
  assert.equal(checkFromCache(found, NOW).status, 'pass');
  assert.equal(checkFromCache(found, new Date(at + RDAP_TTL_MS - 1)).status, 'pass');
  assert.equal(checkFromCache(found, new Date(at + RDAP_TTL_MS + 1)), null);

  const err = { at, kind: 'error' };
  assert.equal(checkFromCache(err, NOW).status, 'info');
  assert.equal(checkFromCache(err, new Date(at + RDAP_ERROR_TTL_MS + 1)), null);

  const missing = { at, kind: 'missing' };
  assert.match(checkFromCache(missing, NOW).detail, /No public registration date/);
  assert.equal(checkFromCache(missing, new Date(at + RDAP_MISSING_TTL_MS + 1)), null);

  for (const bad of [null, {}, { at: 'x' }, { at: at + 60000, kind: 'found' }]) assert.equal(checkFromCache(bad, NOW), null);
});

// ---- Feature module, with fake chrome.storage and fetch ----------------------
test('domain-age hook: opt-in, caching, dedupe, never throws', async () => {
  const store = {};
  globalThis.chrome = {
    storage: { local: {
      get: async (k) => (k in store ? { [k]: store[k] } : {}),
      set: async (obj) => { Object.assign(store, obj); },
    } },
  };
  const calls = [];
  const realFetch = globalThis.fetch;
  let respond = () => new Response(JSON.stringify({ events: [{ eventAction: 'registration', eventDate: new Date(Date.now() - 3 * 86400000).toISOString() }] }), { status: 200 });
  globalThis.fetch = async (url, opts) => { calls.push({ url: String(url), opts }); await new Promise((r) => setTimeout(r, 10)); return respond(); };

  try {
    const { domainAgeHook, register } = await import('../src/features/domain-age.js');
    const on = { domainAge: true };

    assert.equal(await domainAgeHook({ url: 'https://new-site.com/', settings: { domainAge: false } }), null);
    assert.equal(await domainAgeHook({ url: 'http://localhost:8765/', settings: on }), null);
    assert.equal(await domainAgeHook({ url: 'http://192.168.0.1/', settings: on }), null);
    assert.equal(await domainAgeHook({ url: 'not a url', settings: on }), null);
    assert.equal(calls.length, 0);

    // Well-known brands are never sent anywhere.
    const brand = await domainAgeHook({ url: 'https://www.paypal.com/signin', settings: on });
    assert.equal(brand.checks[0].status, 'pass');
    assert.equal(calls.length, 0);

    // Concurrent lookups share a single request; only the registrable domain is sent.
    const [a, b] = await Promise.all([
      domainAgeHook({ url: 'https://login.new-site.com/a?secret=1', settings: on }),
      domainAgeHook({ url: 'https://www.new-site.com/b', settings: on }),
    ]);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://rdap.org/domain/new-site.com');
    assert.equal(calls[0].opts.credentials, 'omit');
    assert.ok(calls[0].opts.signal);
    assert.equal(a.section, 'phishing');
    assert.equal(a.checks[0].status, 'fail');
    assert.deepEqual(a, b);
    assert.equal(store['rdap:new-site.com'].kind, 'found');

    // Served from cache afterwards.
    await domainAgeHook({ url: 'https://new-site.com/', settings: on });
    assert.equal(calls.length, 1);

    // Failures become info checks and are cached briefly.
    respond = () => { throw new TypeError('Failed to fetch'); };
    const off = await domainAgeHook({ url: 'https://offline.example.org/', settings: on });
    assert.equal(off.checks[0].status, 'info');
    assert.equal(store['rdap:example.org'].kind, 'error');
    respond = () => new Response(JSON.stringify(RDAP_ORG_404), { status: 404 });
    const miss = await domainAgeHook({ url: 'https://shop.de/', settings: on });
    assert.equal(miss.checks[0].status, 'info');
    assert.equal(store['rdap:shop.de'].kind, 'missing');
    respond = () => new Response('<html>oops</html>', { status: 200 });
    assert.equal((await domainAgeHook({ url: 'https://weird.net/', settings: on })).checks[0].status, 'info');

    // Broken storage must not break the hook.
    globalThis.chrome.storage.local.get = async () => { throw new Error('boom'); };
    globalThis.chrome.storage.local.set = async () => { throw new Error('boom'); };
    respond = () => new Response(JSON.stringify(VERISIGN_EXAMPLE_COM), { status: 200 });
    assert.equal((await domainAgeHook({ url: 'https://example.com/', settings: on })).checks[0].status, 'pass');

    const hooks = [];
    register({ addInputHook: (fn) => hooks.push(fn) });
    assert.equal(hooks.length, 1);
  } finally {
    globalThis.fetch = realFetch;
    delete globalThis.chrome;
  }
});
