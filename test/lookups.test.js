import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectInput, refang, buildLookups, quickLookups, hashAlgorithm, SERVICES, toolkitPath } from '../src/lib/lookups.js';

test('refang undoes common defanging', () => {
  assert.equal(refang('hxxps://evil[.]example[.]com/login'), 'https://evil.example.com/login');
  assert.equal(refang('bad(.)site'), 'bad.site');
  assert.equal(refang('user[at]mail[dot]com'), 'user@mail.com');
});

test('detectInput recognises each type', () => {
  assert.equal(detectInput('https://Example.com/a?b=1').type, 'url');
  assert.equal(detectInput('https://Example.com/a?b=1').domain, 'example.com');
  assert.equal(detectInput('example.com').type, 'domain');
  assert.equal(detectInput('xn--80ak6aa92e.com').type, 'domain');
  assert.equal(detectInput('example.com/login').type, 'url');
  assert.equal(detectInput('8.8.8.8').type, 'ip');
  assert.equal(detectInput('2001:4860:4860::8888').type, 'ip');
  assert.equal(detectInput('d41d8cd98f00b204e9800998ecf8427e').type, 'hash');
  assert.equal(detectInput('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').label, 'SHA256 file hash');
  assert.equal(detectInput('me@example.com').type, 'email');
  assert.equal(detectInput('hello world').type, null);
  assert.equal(detectInput('999.1.1.1').type, null);
  assert.equal(detectInput('').type, null);
});

test('hashAlgorithm by length', () => {
  assert.equal(hashAlgorithm('a'.repeat(32)), 'md5');
  assert.equal(hashAlgorithm('a'.repeat(40)), 'sha1');
  assert.equal(hashAlgorithm('a'.repeat(64)), 'sha256');
});

test('web addresses share only the domain by default', () => {
  const d = detectInput('https://bank.example.com/reset?token=SECRET123');
  const links = buildLookups(d).flatMap((g) => g.links);
  assert.ok(links.length >= 8);
  for (const l of links) {
    assert.doesNotMatch(l.url, /SECRET123/, `${l.id} leaked the full URL`);
    assert.equal(l.shares, 'bank.example.com');
  }
});

test('full address is shared only with services that accept URLs, when opted in', () => {
  const d = detectInput('https://bank.example.com/reset?token=SECRET123');
  const links = buildLookups(d, { shareFullUrl: true }).flatMap((g) => g.links);
  const vt = links.find((l) => l.id === 'virustotal');
  assert.match(vt.url, /SECRET123/);
  assert.match(vt.url, /%253A%252F%252F/, 'VirusTotal search is double-encoded');
  assert.doesNotMatch(links.find((l) => l.id === 'ssllabs').url, /SECRET123/, 'domain-only services still get the domain');
});

test('every link is https and values are encoded', () => {
  for (const input of ['https://a.example/x y"<>', 'example.com', '1.2.3.4', 'a'.repeat(64), 'me@example.com']) {
    for (const l of buildLookups(detectInput(input), { shareFullUrl: true }).flatMap((g) => g.links)) {
      assert.match(l.url, /^https:\/\//);
      assert.doesNotMatch(l.url, /[<>"\s]/, `${l.id}: ${l.url}`);
    }
  }
});

test('lookups are grouped by input type', () => {
  const cats = (input) => buildLookups(detectInput(input)).map((g) => g.category);
  assert.deepEqual(cats('1.2.3.4'), ['reputation', 'ip']);
  assert.deepEqual(cats('a'.repeat(64)), ['reputation', 'file']);
  assert.deepEqual(cats('me@example.com'), ['account']);
  assert.ok(cats('example.com').includes('security'));
  // The email itself is never put into a URL.
  for (const l of buildLookups(detectInput('me@example.com')).flatMap((g) => g.links)) assert.doesNotMatch(l.url, /me@example/);
});

test('MalwareBazaar search uses the right hash prefix', () => {
  const l = buildLookups(detectInput('a'.repeat(40))).flatMap((g) => g.links).find((x) => x.id === 'malwarebazaar');
  assert.match(l.url, /search=sha1%3A/);
});

test('quickLookups and toolkitPath', () => {
  assert.deepEqual(quickLookups('example.com').map((l) => l.id), ['virustotal', 'safebrowsing', 'ssllabs', 'icann']);
  assert.equal(toolkitPath('a b'), 'src/toolkit/toolkit.html?q=a%20b');
  assert.equal(toolkitPath(), 'src/toolkit/toolkit.html');
  assert.equal(new Set(SERVICES.map((s) => s.id)).size, SERVICES.length, 'unique ids');
});

test('IPv6 web addresses get IP lookups, not domain lookups', () => {
  const groups = buildLookups(detectInput('https://[2001:db8::1]/login'));
  assert.deepEqual(groups.map((g) => g.category), ['reputation', 'ip']);
  const ids = groups.flatMap((g) => g.links).map((l) => l.id);
  assert.ok(ids.includes('abuseipdb') && ids.includes('shodan'));
  assert.ok(!ids.includes('ssllabs') && !ids.includes('icann'));
});
