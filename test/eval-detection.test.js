// scripts/eval-detection.mjs: the offline URL-check evaluation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classify, namesBrand, platformOf, evaluate, renderMarkdown } from '../scripts/eval-detection.mjs';

test('classify matches what the extension would do', () => {
  assert.equal(classify('https://paypal.com.secure-login.invalid/'), 'blocked');
  assert.equal(classify('https://secure-paypal-login.com/'), 'warned');
  assert.equal(classify('https://www.wikipedia.org/'), 'clean');
});

test('namesBrand looks through separators but ignores short names', () => {
  assert.ok(namesBrand('login-face.book-verify.example'));
  assert.ok(namesBrand('www.netflix-login.blogspot.com'));
  assert.ok(!namesBrand('account-review-4821.example'));
});

test('platformOf names the shared host or second-level domain a site sits under', () => {
  assert.equal(platformOf('evil.onrender.com'), 'onrender.com');
  assert.equal(platformOf('a.b.evil.pages.dev'), 'pages.dev');
  assert.equal(platformOf('shop.co.uk'), 'co.uk');
  assert.equal(platformOf('www.example.com'), null);
});

test('evaluate tallies verdicts and never puts phishing URLs in the output', () => {
  const phish = ['https://paypal.com.secure-login.invalid/a', 'https://secure-paypal-login.com/', 'https://x.pages.dev/', 'not a url'];
  const r = evaluate(phish, ['wikipedia.org', 'paypa1.com']);
  assert.equal(r.phishing.total, 3); // the unparsable line is skipped
  assert.deepEqual(r.phishing.verdicts, { blocked: 1, warned: 1, clean: 1 });
  assert.deepEqual(r.phishing.topPlatforms, [['pages.dev', 1]]);
  assert.deepEqual(r.legitimate.falseBlocks, ['paypa1.com']);
  const md = renderMarkdown(r, { date: '2026-01-01', phishSource: 'test', legitSource: 'test', phishSha: 'a'.repeat(64), legitSha: 'b'.repeat(64) });
  assert.ok(!md.includes('secure-login.invalid') && !md.includes('x.pages.dev'));
  assert.match(md, /\| Phishing, all \| 3 \| 1 \(33\.3%\)/);
});
