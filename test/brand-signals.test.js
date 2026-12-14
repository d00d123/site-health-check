import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { scoreBrandSignals, cleanSignals } from '../src/lib/brand-signals.js';
import { analyzeBrandSignals } from '../src/lib/brand-checks.js';
import { buildReport } from '../src/lib/scoring.js';

// ---- Fixtures: what src/content/brand.js would collect on each page ----------
const F = {
  paypalKit: {
    url: 'https://secure-update-4471.top/webapps/signin.php',
    signals: {
      title: 'Log in to your PayPal account', logos: ['PayPal', 'pp logo 100px'],
      headings: ['Log in'], buttons: ['Next', 'Log In'], copyright: '© 1999-2024 PayPal, Inc. All rights reserved.',
      password: 1, formHosts: ['secure-update-4471.top'], php: true,
      assetHosts: ['www.paypalobjects.com'],
    },
  },
  office365: {
    url: 'https://login-office-portal.web.app/index.html',
    signals: {
      title: 'Sign in to Office 365', logos: ['Microsoft'], headings: ['Sign in'], buttons: ['Next'],
      password: 1, formHosts: ['collect.example-mailer.ru'],
    },
  },
  paypalNews: {
    url: 'https://news.example.com/2024/paypal-earnings',
    signals: {
      title: 'PayPal earnings beat expectations as Venmo grows', site: 'Example News',
      headings: ['PayPal stock jumps 8% after earnings', 'What PayPal said about Venmo'], buttons: ['Subscribe'],
      logos: ['Example News'], copyright: '© 2024 Example News',
    },
  },
  googleSso: {
    url: 'https://app.acmenotes.io/login',
    signals: {
      title: 'Acme Notes – Log in', site: 'Acme Notes', headings: ['Log in to Acme Notes'],
      buttons: ['Sign in with Google', 'Continue with Microsoft', 'Log in'], logos: ['Acme Notes'],
      password: 1, formHosts: ['app.acmenotes.io'],
    },
  },
  realMicrosoft: {
    url: 'https://login.microsoftonline.com/common/oauth2/authorize',
    signals: { title: 'Sign in to your account', logos: ['Microsoft'], headings: ['Sign in'], password: 1, assetHosts: ['aadcdn.msftauth.net'] },
  },
  realPaypal: {
    url: 'https://www.paypal.com/signin',
    signals: { title: 'Log in to your PayPal account', logos: ['PayPal'], password: 1, assetHosts: ['www.paypalobjects.com'] },
  },
  giftCardShop: {
    url: 'https://gifthub-store.com/products/netflix-gift-card-50',
    signals: {
      title: 'Netflix Gift Card $50 – GiftHub', site: 'GiftHub',
      headings: ['Netflix Gift Card', 'Customer reviews'], buttons: ['Add to cart', 'Log in'],
      logos: ['GiftHub', 'Netflix Gift Card $50'], copyright: '© 2025 GiftHub, Powered by Shopify',
      password: 1, formHosts: ['gifthub-store.com'],
    },
  },
};

const score = (name) => scoreBrandSignals(F[name].signals, F[name].url);

// ---- scoreBrandSignals -------------------------------------------------------
test('PayPal kit on a random .top domain with hot-linked logo and password: high', () => {
  const r = score('paypalKit');
  assert.equal(r.brand, 'PayPal');
  assert.equal(r.official, 'paypal.com');
  assert.equal(r.confidence, 'high');
  assert.equal(r.hotlink, true);
  assert.ok(r.reasons.some((x) => x.includes('paypalobjects.com')));
  assert.ok(r.reasons.some((x) => x.includes('secure-update-4471.top')));
});

test('Microsoft 365 lookalike with "Sign in to Office 365" and a password: high', () => {
  const r = score('office365');
  assert.equal(r.brand, 'Microsoft');
  assert.equal(r.confidence, 'high');
  // Without the logo it is still at least a warning.
  const noLogo = scoreBrandSignals({ ...F.office365.signals, logos: [] }, F.office365.url);
  assert.ok(['high', 'medium'].includes(noLogo.confidence), noLogo.confidence);
});

test('news article about PayPal without a login form: nothing', () => {
  assert.equal(score('paypalNews').confidence, null);
  // Even with a newsletter password box it is product/news context, not impersonation.
  const withLogin = scoreBrandSignals({ ...F.paypalNews.signals, password: 1 }, F.paypalNews.url);
  assert.notEqual(withLogin.confidence, 'high');
  assert.notEqual(withLogin.confidence, 'medium');
});

test('legit site with "Sign in with Google" and its own password form: nothing', () => {
  const r = score('googleSso');
  assert.equal(r.brand, null);
  assert.equal(r.confidence, null);
});

test('real login.microsoftonline.com and www.paypal.com: nothing', () => {
  assert.equal(score('realMicrosoft').confidence, null);
  assert.equal(score('realPaypal').confidence, null);
  assert.equal(scoreBrandSignals(F.paypalKit.signals, 'https://www.paypal.com/de/signin').confidence, null);
  assert.equal(scoreBrandSignals({ title: 'Gmail', logos: ['Google'], password: 1 }, 'https://accounts.google.co.uk/').confidence, null);
  assert.equal(scoreBrandSignals({ title: 'Amazon Sign-In', logos: ['amazon'], password: 1 }, 'https://www.amazon.de/ap/signin').confidence, null);
});

test('Shopify store selling Netflix gift cards: nothing', () => {
  const r = score('giftCardShop');
  assert.equal(r.confidence, null);
});

test('identity providers showing a brand are never flagged', () => {
  for (const url of ['https://acme.okta.com/', 'https://acme.b2clogin.com/', 'https://acme.onelogin.com/login', 'https://api-1234.duosecurity.com/frame', 'https://acme.auth0.com/login']) {
    assert.equal(scoreBrandSignals(F.office365.signals, url).confidence, null, url);
  }
});

test('localhost is ignored unless it is the opt-in demo page', () => {
  const local = 'http://localhost:8765/test/demo/brand.html';
  assert.equal(scoreBrandSignals(F.paypalKit.signals, local).confidence, null);
  assert.equal(scoreBrandSignals({ ...F.paypalKit.signals, demo: true }, local).confidence, 'high');
  assert.equal(scoreBrandSignals({ ...F.paypalKit.signals, demo: true }, 'http://127.0.0.1:9/x').confidence, 'high');
});

test('the demo flag never lowers anything on real sites', () => {
  for (const name of Object.keys(F)) {
    const { signals, url } = F[name];
    assert.deepEqual(scoreBrandSignals({ ...signals, demo: true }, url), scoreBrandSignals(signals, url), name);
  }
});

test('a brand mention alone, or a hot-linked image alone, is not enough', () => {
  const u = 'https://random-blog.example/';
  assert.equal(scoreBrandSignals({ title: 'Log in to your PayPal account', logos: ['PayPal'] }, u).confidence, null); // no credential field
  const onlyImage = scoreBrandSignals({ title: 'My blog', site: 'My blog', password: 1, assetHosts: ['m.media-amazon.com'] }, u);
  assert.notEqual(onlyImage.confidence, 'high');
  assert.notEqual(onlyImage.confidence, 'medium');
  const footerIcons = scoreBrandSignals({ title: 'Member login', logos: ['Facebook', 'Instagram'], password: 1 }, u);
  assert.ok(footerIcons.confidence == null || footerIcons.confidence === 'low', footerIcons.confidence);
});

test('bank comparison page mentioning several brands stays low', () => {
  const r = scoreBrandSignals({
    title: 'Chase vs Bank of America vs Wells Fargo: best checking accounts', site: 'MoneyBlog',
    headings: ['Bank of America review', 'Wells Fargo review'], password: 1,
  }, 'https://moneyblog.example/compare');
  assert.ok(r.confidence == null || r.confidence === 'low', r.confidence);
});

test('ambiguous words only count when used as the page identity', () => {
  const u = 'https://weather.example/';
  const r = scoreBrandSignals({ title: 'Weekend outlook: rain', site: 'WeatherNow', headings: ['Apple harvest outlook'], password: 1 }, u);
  assert.ok(r.confidence == null || r.confidence === 'low', r.confidence);
  const kit = scoreBrandSignals({ title: 'Chase Online - Sign in', logos: ['Chase'], password: 1, otp: 1 }, 'https://chase-verify.example.top/');
  assert.equal(kit.brand, 'Chase');
  assert.equal(kit.confidence, 'high');
});

test('wallet kits asking for a recovery phrase count as credential pages', () => {
  const r = scoreBrandSignals({ title: 'MetaMask - Restore your wallet', logos: ['metamask fox'], headings: ['Import your MetaMask wallet'], seed: 1 }, 'https://metamask-restore.example.xyz/');
  assert.equal(r.brand, 'MetaMask');
  assert.ok(['high', 'medium'].includes(r.confidence), r.confidence);
});

test('cleanSignals bounds and whitelists untrusted data', () => {
  const c = cleanSignals({
    title: 'x'.repeat(5000), headings: Array(50).fill('PayPal'), password: 1e9, card: -3, otp: 'yes',
    assetHosts: ['www.paypalobjects.com', 'bad host!', 42], formHosts: ['<script>'], demo: 'true', extra: 'dropped',
  });
  assert.equal(c.title.length, 120);
  assert.equal(c.headings.length, 6);
  assert.equal(c.password, 99);
  assert.equal(c.card, 0);
  assert.equal(c.otp, 0);
  assert.deepEqual(c.assetHosts, ['www.paypalobjects.com']);
  assert.deepEqual(c.formHosts, []);
  assert.equal(c.demo, false);
  assert.equal('extra' in c, false);
  assert.equal(cleanSignals(null).password, 0);
  assert.equal(scoreBrandSignals('junk', 'not a url').confidence, null);
});

test('homoglyph letters in page text are still matched', () => {
  const r = scoreBrandSignals({ title: 'Log in to your Pаypаl account', logos: ['PаyPal'], password: 1 }, 'https://x-4471.top/'); // Cyrillic а
  assert.equal(r.brand, 'PayPal');
});

// ---- analyzeBrandSignals -----------------------------------------------------
const check = (name, extra = {}) => analyzeBrandSignals({ brand: { ...F[name].signals, ...extra } }, F[name].url);

test('analyzeBrandSignals: high is a critical fail, medium a warning', () => {
  const [high] = check('paypalKit');
  assert.equal(high.id, 'brand-impersonation');
  assert.equal(high.status, 'fail');
  assert.equal(high.critical, true);
  assert.equal(high.penalty, 60);
  assert.match(high.detail, /secure-update-4471\.top/);
  assert.match(high.detail, /paypal\.com/);

  const medium = analyzeBrandSignals({ brand: { title: 'PayPal', site: 'PayPal', password: 1 } }, 'https://pp-help.example.net/');
  assert.equal(medium[0].status, 'warn');
  assert.equal(medium[0].penalty, 20);
  assert.equal(medium[0].critical, undefined);
});

test('analyzeBrandSignals: login pages without impersonation pass; no data or no credential field returns nothing', () => {
  assert.equal(check('googleSso')[0].status, 'pass');
  assert.equal(check('googleSso')[0].detail, 'No signs this login page is imitating another company.');
  assert.equal(check('realPaypal')[0].status, 'pass');
  assert.equal(check('giftCardShop')[0].status, 'pass');
  assert.deepEqual(check('paypalNews'), []);
  assert.deepEqual(analyzeBrandSignals(null, 'https://x.com/'), []);
  assert.deepEqual(analyzeBrandSignals({}, 'https://x.com/'), []);
  assert.deepEqual(analyzeBrandSignals({ brand: 'junk' }, 'https://x.com/'), []);
  assert.deepEqual(analyzeBrandSignals({ brand: [1, 2] }, 'https://x.com/'), []);
});

test('analyzeBrandSignals never echoes page text', () => {
  const evil = analyzeBrandSignals({ brand: { ...F.paypalKit.signals, title: 'Log in to your PayPal account <img src=x onerror=alert(1)>' } }, F.paypalKit.url);
  assert.ok(!JSON.stringify(evil).includes('onerror'));
});

test('a high-confidence fake caps Safety at F through buildReport', () => {
  const report = buildReport({
    url: F.paypalKit.url, headers: {}, cookies: [], page: { forms: [], links: [] }, thirdParty: {},
    guards: { brand: F.paypalKit.signals },
  });
  const c = report.sections.find((s) => s.id === 'phishing').checks.find((x) => x.id === 'brand-impersonation');
  assert.equal(c.status, 'fail');
  assert.equal(report.grade, 'F');
});

// ---- The content script: shared core + its own domain helpers ----------------
const read = (p) => readFileSync(new URL(`../src/content/${p}`, import.meta.url), 'utf8');
test('the content script (shared.js domain helpers + brand-core.js) scores every fixture like the lib', () => {
  // Outside a page (no `window`), brand.js exposes its helpers instead of running.
  const sandbox = vm.createContext({ URL });
  for (const f of ['../lib/psl.js', 'shared.js', 'brand-core.js', 'brand.js']) vm.runInContext(read(f), sandbox);
  const H = sandbox.__shcBrandHelpers;
  assert.ok(H, 'brand.js did not expose __shcBrandHelpers');
  for (const [name, { signals, url }] of Object.entries(F)) {
    const a = JSON.parse(JSON.stringify(H.score(signals, url)));
    const b = scoreBrandSignals(signals, url);
    assert.deepEqual(a, b, name);
  }
  // Its small domain helpers agree with domain.js on the cases that matter here.
  assert.equal(H.regDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(H.isLocal('localhost'), true);
  assert.equal(H.isLocal('192.168.1.5'), true);
  assert.equal(H.isLocal('example.com'), false);
});
