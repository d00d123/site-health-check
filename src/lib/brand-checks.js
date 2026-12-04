// Turns the brand signals from src/content/brand.js into the "brand-impersonation"
// check for the Phishing Signals section. The data comes from a content script
// running on an untrusted page (the page could even forge it, which can only
// hurt its own grade), so it is re-validated by cleanSignals() and re-scored
// here with the pure scoring function. Page-made strings are never shown: the
// detail text only uses brand names from our own table and the page's host.
//
// guards: null (no page scan yet) or { brand?: signals } (see brand-signals.js)
import { scoreBrandSignals, cleanSignals } from './brand-signals.js';

const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);

export function analyzeBrandSignals(guards, url) {
  const data = obj(obj(guards)?.brand);
  if (!data) return [];
  const signals = cleanSignals(data);
  if (!(signals.password || signals.otp || signals.card || signals.seed)) return []; // not a login / payment page

  let host = '';
  try { host = new URL(url).hostname; } catch { return []; }
  const r = scoreBrandSignals(signals, url);
  // The lead sentence already names the host and the real site.
  const why = r.reasons.filter((x) => !x.startsWith('It is on ')).slice(0, 6).join(' ');

  if (r.confidence === 'high') {
    return [{
      id: 'brand-impersonation', label: `Fake ${r.brand} login page`, status: 'fail', critical: true, penalty: 60,
      detail: `This page is dressed up as ${r.brand}, but it is on ${host}, not ${r.official}. ${why}`,
      fix: `Don't sign in here. Type ${r.official} into the address bar yourself, or use the official app.`,
    }];
  }
  if (r.confidence === 'medium') {
    return [{
      id: 'brand-impersonation', label: `May be imitating ${r.brand}`, status: 'warn', penalty: 20,
      detail: `This sign-in page uses the ${r.brand} name, but it is on ${host}, not ${r.official}. ${why}`,
      fix: `If you meant to sign in to ${r.brand}, go to ${r.official} yourself instead.`,
    }];
  }
  return [{
    id: 'brand-impersonation', label: 'Brand impersonation', status: 'pass',
    detail: 'No signs this login page is imitating another company.',
  }];
}
