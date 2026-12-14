import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeUrl, isShortener } from '../src/lib/link-analysis.js';

const ids = (r) => r.checks.map((c) => c.id);

test('normal https link is safe', () => {
  const r = analyzeUrl('https://www.example.com/page');
  assert.equal(r.verdict, 'safe');
  assert.equal(r.host, 'www.example.com');
  assert.equal(r.domain, 'example.com');
  assert.equal(r.canOpen, true);
  assert.ok(ids(r).includes('https'));
});

test('javascript: and data: links are dangerous and cannot be opened', () => {
  for (const [url, id] of [['javascript:alert(document.cookie)', 'javascript'], ['data:text/html;base64,PGgxPkhpPC9oMT4=', 'data'], ['JavaScript:void(0)', 'javascript']]) {
    const r = analyzeUrl(url);
    assert.equal(r.verdict, 'danger', url);
    assert.equal(r.canOpen, false);
    assert.equal(r.host, null);
    assert.deepEqual(ids(r), [id]);
  }
});

test('http links get a caution', () => {
  const r = analyzeUrl('http://example.com/');
  assert.equal(r.verdict, 'caution');
  assert.equal(r.checks[0].id, 'http');
  // ...but local development addresses don't.
  assert.equal(analyzeUrl('http://localhost:8765/').verdict, 'safe');
});

test('lookalikes, punycode and the "@" trick are dangerous', () => {
  assert.equal(analyzeUrl('https://paypa1.com/login').verdict, 'danger');
  const puny = analyzeUrl('https://xn--pple-43d.com/');
  assert.equal(puny.verdict, 'danger');
  assert.ok(ids(puny).includes('punycode'));
  assert.notEqual(puny.displayHost, puny.host);
  const at = analyzeUrl('https://www.paypal.com@evil.example/');
  assert.equal(at.verdict, 'danger');
  assert.equal(at.host, 'evil.example');
  assert.equal(at.checks[0].id, 'url-userinfo'); // fails sort first
});

test('raw IP addresses get a caution', () => {
  const r = analyzeUrl('https://203.0.113.9/login');
  assert.equal(r.verdict, 'caution');
  assert.ok(ids(r).includes('ip-host'));
});

test('known shorteners are flagged so the page can offer to reveal them', () => {
  const r = analyzeUrl('https://bit.ly/3abcdef');
  assert.equal(r.verdict, 'caution');
  assert.equal(r.isShortener, true);
  assert.ok(isShortener('www.tinyurl.com'));
  assert.ok(!isShortener('example.com'));
});

test('links that forward to another site are flagged', () => {
  const r = analyzeUrl('https://www.google.com/url?q=https://evil.example/');
  assert.equal(r.verdict, 'caution');
  assert.ok(ids(r).includes('redirect-param'));
  assert.ok(!ids(analyzeUrl('https://example.com/?next=https://www.example.com/a')).includes('redirect-param'));
});

test('non-web and invalid links', () => {
  assert.equal(analyzeUrl('mailto:someone@example.com').verdict, 'safe');
  assert.equal(analyzeUrl('mailto:someone@example.com').canOpen, false);
  assert.equal(analyzeUrl('file:///etc/passwd').verdict, 'caution');
  assert.equal(analyzeUrl('not a url').verdict, 'caution');
  assert.equal(analyzeUrl(undefined).verdict, 'caution');
});

