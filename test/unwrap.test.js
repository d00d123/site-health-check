import { test } from 'node:test';
import assert from 'node:assert/strict';
import { unwrapUrl, decodeProofpointV3 } from '../src/lib/unwrap.js';

const final = (u) => unwrapUrl(u).final;

test('Microsoft Safe Links', () => {
  const r = unwrapUrl('https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin%3Fid%3D1&data=05%7C01%7Cx&sdata=abc&reserved=0');
  assert.equal(r.final, 'https://evil.example/login?id=1');
  assert.equal(r.steps[0].via, 'Microsoft Safe Links');
  assert.equal(r.changed, true);
});

test('Proofpoint v1 and v2', () => {
  assert.equal(final('https://urldefense.proofpoint.com/v1/url?u=https%3A%2F%2Fevil.example%2Fa&k=abc&r=def'), 'https://evil.example/a');
  assert.equal(final('https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_path-3Fa-3D1&d=DwMF&c=x&r=y&m=z&s=w&e='), 'https://evil.example/path?a=1');
});

test('Proofpoint v3: single and run-length placeholders', () => {
  // "*" consumes one char from the base64url bytes; "**A" consumes 2.
  const enc = Buffer.from('?=ab').toString('base64url'); // "?", "=", then "ab" via **A
  const url = `https://urldefense.com/v3/__https://evil.example/x*q*1&**A__;${enc}!!SIG$`;
  assert.equal(decodeProofpointV3(url), 'https://evil.example/x?q=1&ab');
  assert.equal(final(url), 'https://evil.example/x?q=1&ab');
});

test('Google, Facebook, LinkedIn, Slack, YouTube, Barracuda', () => {
  assert.equal(final('https://www.google.com/url?q=https://evil.example/&sa=D'), 'https://evil.example/');
  assert.equal(final('https://www.google.co.uk/url?url=https%3A%2F%2Fevil.example%2F'), 'https://evil.example/');
  assert.equal(final('https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.example%2F&h=AT0'), 'https://evil.example/');
  assert.equal(final('https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fevil.example%2F'), 'https://evil.example/');
  assert.equal(final('https://slack-redir.net/link?url=https%3A%2F%2Fevil.example%2F'), 'https://evil.example/');
  assert.equal(final('https://www.youtube.com/redirect?q=https%3A%2F%2Fevil.example%2F&v=1'), 'https://evil.example/');
  assert.equal(final('https://linkprotect.cudasvc.com/url?a=https%3a%2f%2fevil.example%2f&c=E,1'), 'https://evil.example/');
});

test('nested wrappers are fully unwrapped', () => {
  const inner = 'https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_&d=x';
  const outer = `https://nam02.safelinks.protection.outlook.com/?url=${encodeURIComponent(inner)}&data=1`;
  const r = unwrapUrl(outer);
  assert.equal(r.final, 'https://evil.example/');
  assert.deepEqual(r.steps.map((s) => s.via), ['Microsoft Safe Links', 'Proofpoint URL Defense (v2)']);
});

test('generic redirect parameters, plain and base64', () => {
  assert.equal(final('https://tracker.example/click?id=5&url=https%3A%2F%2Fevil.example%2F'), 'https://evil.example/');
  const b64 = Buffer.from('https://evil.example/pay').toString('base64url');
  const r = unwrapUrl(`https://news.example/out?target=${b64}`);
  assert.equal(r.final, 'https://evil.example/pay');
  assert.match(r.steps[0].via, /base64/);
});

test('ordinary links are left alone', () => {
  for (const u of ['https://example.com/search?q=hello', 'https://example.com/?u=123', 'https://github.com/login?return_to=%2Fsettings']) {
    const r = unwrapUrl(u);
    assert.equal(r.changed, false, u);
    assert.equal(r.final, u);
  }
});

test('opaque trackers are named, not guessed', () => {
  const r = unwrapUrl('https://protect-eu.mimecast.com/s/AbCdEfGh?domain=evil.example');
  assert.equal(r.changed, false);
  assert.equal(r.opaque, 'Mimecast');
});

test('a wrapped javascript: link is flagged, not followed', () => {
  const r = unwrapUrl('https://www.google.com/url?q=javascript:alert(1)');
  assert.equal(r.changed, false);
  assert.equal(r.hiddenScheme, 'javascript:');
});

test('depth is capped against loops', () => {
  let u = 'https://evil.example/';
  for (let i = 0; i < 10; i++) u = `https://www.google.com/url?q=${encodeURIComponent(u)}`;
  assert.equal(unwrapUrl(u).steps.length, 6);
});

test('search links are not mistaken for redirects', () => {
  for (const u of [
    'https://www.bing.com/search?q=https%3A%2F%2Fevil.example%2F',
    'https://duckduckgo.com/?q=https://evil.example/',
    'https://accounts.example.com/login?next=https://app.example.com/dashboard',
  ]) assert.equal(unwrapUrl(u).changed, false, u);
  // …but the same weak names on a redirect path still unwrap.
  assert.equal(unwrapUrl('https://news.example/out?u=https%3A%2F%2Fevil.example%2F').final, 'https://evil.example/');
});
