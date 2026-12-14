import { test } from 'node:test';
import assert from 'node:assert/strict';
import { siteOrigins, siteHostnames, CHROME_STORAGE_TYPES } from '../src/lib/site-data.js';

test('siteOrigins covers the page origin and bare/www forms over http and https', () => {
  const o = siteOrigins('https://shop.example.co.uk/cart', 'example.co.uk');
  for (const expected of ['https://shop.example.co.uk', 'http://shop.example.co.uk', 'https://example.co.uk', 'http://example.co.uk', 'https://www.example.co.uk', 'http://www.example.co.uk']) {
    assert.ok(o.includes(expected), expected);
  }
  assert.equal(new Set(o).size, o.length, 'no duplicates');
});

test('siteOrigins keeps a non-default port for the page host', () => {
  const o = siteOrigins('http://127.0.0.1:8765/test', '127.0.0.1');
  assert.ok(o.includes('http://127.0.0.1:8765'));
  assert.ok(!o.some((x) => x.includes('www.127')), 'no www. for IPs');
});

test('siteHostnames for Firefox', () => {
  assert.deepEqual(siteHostnames('https://www.example.com/', 'example.com'), ['www.example.com', 'example.com']);
  assert.deepEqual(siteHostnames('https://app.example.com/', 'example.com'), ['app.example.com', 'example.com', 'www.example.com']);
  assert.deepEqual(siteHostnames('http://10.0.0.5/', '10.0.0.5'), ['10.0.0.5']);
});

test('cookies are not in the browsingData types (they are cleared store-aware via chrome.cookies)', () => {
  assert.equal(CHROME_STORAGE_TYPES.cookies, undefined);
  assert.equal(CHROME_STORAGE_TYPES.localStorage, true);
});
