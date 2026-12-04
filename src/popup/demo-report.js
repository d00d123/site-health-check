// Sample input used when popup.html is opened outside the extension (for
// previewing the UI and taking README screenshots). Runs the real scoring and
// history code.
import { buildReport } from '../lib/scoring.js';
import { recordVisit, historySummary } from '../lib/history.js';

const DAY = 86_400_000;

function demoInput(overrides = {}) {
  return {
    url: 'https://shop.example.com/checkout',
    headersSource: 'live',
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://www.googletagmanager.com",
      'x-content-type-options': 'nosniff',
      'server': 'nginx/1.18.0',
      'x-powered-by': 'Express',
    },
    cookies: [
      { name: 'session_id', secure: true, httpOnly: true, sameSite: 'lax' },
      { name: 'cart_token', secure: true, httpOnly: false, sameSite: 'lax' },
      { name: '_ga', secure: false, httpOnly: false, sameSite: 'unspecified' },
      { name: 'promo', secure: true, httpOnly: false, sameSite: 'no_restriction' },
    ],
    page: {
      passwordFields: 1,
      forms: [{ actionHost: 'shop.example.com', crossSite: false, insecure: false, hasPassword: true }],
      mixedContent: { count: 1, examples: ['http://cdn.example.net/banner.jpg'] },
      links: {
        total: 214,
        counts: { shortener: 2, javascript: 5, mismatch: 1, ip: 1 },
        examples: { shortener: 'https://bit.ly/3xYz', ip: 'http://203.0.113.7/promo' },
        mismatched: [{ text: 'example.com', host: 'track.mailer-redirect.io' }],
      },
      code: { secrets: [], cdnScripts: 2, missingSri: 1, sriExamples: ['cdn.jsdelivr.net'] },
    },
    libs: [{ name: 'jQuery', version: '3.4.1' }],
    thirdParty: {
      'googletagmanager.com': 4, 'google-analytics.com': 6, 'facebook.net': 3, 'hotjar.com': 5,
      'doubleclick.net': 2, 'stripe.com': 3, 'jsdelivr.net': 1, 'cloudflare.com': 1,
    },
    ...overrides,
  };
}

export function buildDemoReport() {
  const now = Date.now();
  const base = demoInput();

  // Two earlier visits where the site was healthier: no Hotjar, and its cookie was HttpOnly.
  const { 'hotjar.com': _, ...olderThirdParty } = base.thirdParty;
  const older = demoInput({
    thirdParty: olderThirdParty,
    cookies: base.cookies.map((c) => (c.name === 'cart_token' ? { ...c, httpOnly: true } : c)),
  });

  let entry = recordVisit(null, buildReport(older), 'v1', now - 9 * DAY);
  entry = recordVisit(entry, buildReport(older), 'v2', now - 3 * DAY);
  const report = buildReport(base);
  entry = recordVisit(entry, report, 'v3', now);

  report.history = historySummary(entry);
  report.historyEnabled = true;
  report.trusted = false;
  return report;
}
