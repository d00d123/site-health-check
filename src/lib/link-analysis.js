// Link analysis for the Security Toolkit: combines the
// domain checks from domain.js with link-level checks (scheme, shorteners,
// redirect parameters). Pure functions only (no browser APIs).
import { analyzeDomain, isLocalHost, registrableDomain, toUnicodeHost, SHORTENERS } from './domain.js';

const STATUS_ORDER = { fail: 0, warn: 1, unknown: 2, info: 3, pass: 4 };

export const isShortener = (host) => SHORTENERS.has(String(host).toLowerCase().replace(/^www\./, ''));

/** Query parameters whose value is a full web address on another site (open-redirect style links). */
function embeddedUrls(u) {
  const out = [];
  const ownReg = registrableDomain(u.hostname);
  for (const [, value] of u.searchParams) {
    if (!/^https?:\/\//i.test(value)) continue;
    try {
      const inner = new URL(value);
      if (registrableDomain(inner.hostname) !== ownReg) out.push(inner);
    } catch { /* not a URL */ }
  }
  return out;
}

/**
 * @param {string} raw the link's address
 * @returns {{ verdict: 'safe'|'caution'|'danger', url: string|null, scheme: string|null,
 *   host: string|null, displayHost: string|null, domain: string|null, isShortener: boolean,
 *   canOpen: boolean, checks: { id: string, label: string, status: string, detail: string }[] }}
 */
export function analyzeUrl(raw) {
  const result = {
    verdict: 'safe', url: null, scheme: null, host: null, displayHost: null, domain: null,
    isShortener: false, canOpen: false, checks: [],
  };
  const checks = result.checks;
  const text = String(raw ?? '').trim();

  let u;
  try { u = new URL(text); } catch {
    checks.push({ id: 'parse', label: 'Not a valid address', status: 'warn', detail: 'This link could not be read as a web address.' });
    return finish(result);
  }
  result.url = u.href;
  result.scheme = u.protocol.slice(0, -1);

  switch (u.protocol) {
    case 'javascript:':
      checks.push({
        id: 'javascript', label: 'Runs code instead of opening a page', status: 'fail',
        detail: 'A "javascript:" link runs a script on the page you are on. Real links don\'t need this, and it can be used to steal what you type.',
      });
      return finish(result);
    case 'data:':
      checks.push({
        id: 'data', label: 'Page hidden inside the link', status: 'fail',
        detail: 'A "data:" link contains a whole page or file in the link itself, with no real website behind it. Phishing kits use this to show fake login pages.',
      });
      return finish(result);
    case 'mailto:':
      checks.push({ id: 'mailto', label: 'Email link', status: 'info', detail: 'Opens your email app to write a message. It does not open a website.' });
      return finish(result);
    case 'tel:':
    case 'sms:':
      checks.push({ id: 'phone', label: 'Phone link', status: 'info', detail: 'Starts a call or text message. It does not open a website.' });
      return finish(result);
    case 'http:':
    case 'https:':
      break;
    default:
      checks.push({
        id: 'scheme', label: `Unusual link type (${u.protocol})`, status: 'warn',
        detail: 'This is not a normal web link. It may open another app or a file on your computer.',
      });
      return finish(result);
  }

  const host = u.hostname.toLowerCase();
  result.host = host;
  result.displayHost = toUnicodeHost(host);
  result.domain = registrableDomain(host);
  result.canOpen = true;

  if (u.protocol === 'http:' && isLocalHost(host)) {
    checks.push({ id: 'http', label: 'Not encrypted (http)', status: 'info', detail: 'Common for local and development addresses.' });
  } else if (u.protocol === 'http:') {
    checks.push({
      id: 'http', label: 'Not encrypted (http)', status: 'warn',
      detail: 'Anything you send to this page could be read or changed by others on the same network.',
    });
  } else {
    checks.push({ id: 'https', label: 'Encrypted (https)', status: 'pass', detail: 'The connection to this site is encrypted.' });
  }

  // Domain checks: "@" trick, raw IP, punycode, lookalike brands, risky endings, deep subdomains.
  checks.push(...analyzeDomain(u.href));

  if (isShortener(host)) {
    result.isShortener = true;
    checks.push({
      id: 'shortener', label: 'Shortened link', status: 'warn',
      detail: `${host} is a link shortener, so the real destination is hidden. Use "Reveal destination" to see where it goes.`,
    });
  }

  if (u.port) { // URL drops default ports, so any value here is non-standard
    checks.push({ id: 'port', label: `Unusual port (${u.port})`, status: 'info', detail: 'Most websites don\'t put a port number in their links.' });
  }

  const inner = embeddedUrls(u)[0];
  if (inner) {
    checks.push({
      id: 'redirect-param', label: 'Contains another site\'s address', status: 'warn',
      detail: `This link may forward you on to ${toUnicodeHost(inner.hostname)}. Scammers use trusted sites as a stepping stone this way.`,
    });
  }
  return finish(result);
}

function finish(result) {
  result.checks.sort((a, b) => (STATUS_ORDER[a.status] ?? 5) - (STATUS_ORDER[b.status] ?? 5));
  const statuses = new Set(result.checks.map((c) => c.status));
  result.verdict = statuses.has('fail') ? 'danger' : statuses.has('warn') ? 'caution' : 'safe';
  return result;
}
