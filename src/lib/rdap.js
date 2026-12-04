// Domain age via RDAP (the modern, JSON replacement for WHOIS).
// Pure functions only — no browser APIs — so they can be unit-tested in Node.
// The network lookup and caching live in src/features/domain-age.js.

const RDAP_ENDPOINT = 'https://rdap.org/domain/';
export const RDAP_CACHE_PREFIX = 'rdap:';
export const RDAP_TTL_MS = 7 * 24 * 60 * 60 * 1000; // a registration date doesn't change
export const RDAP_MISSING_TTL_MS = 24 * 60 * 60 * 1000; // registry has no RDAP / no date
export const RDAP_ERROR_TTL_MS = 60 * 60 * 1000; // network error, timeout, rate limit

const DAY_MS = 24 * 60 * 60 * 1000;
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July',
  'August', 'September', 'October', 'November', 'December'];

// Domains we never look up: special-use / non-public TLDs (RFC 6761, 6762, 7686, 8375).
const PRIVATE_TLDS = new Set(['local', 'localhost', 'test', 'example', 'invalid', 'internal', 'lan', 'home', 'corp', 'intranet', 'onion', 'arpa']);

export const rdapUrl = (domain) => RDAP_ENDPOINT + encodeURIComponent(domain);

/** True if `domain` (a registrable domain) is a public name worth an RDAP lookup. */
export function isLookupCandidate(domain) {
  if (typeof domain !== 'string' || domain.length > 253) return false;
  const d = domain.toLowerCase().replace(/\.$/, '');
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) return false; // needs a dot; ASCII/punycode only
  if (/^\d+(\.\d+)*$/.test(d)) return false; // IPv4
  return !PRIVATE_TLDS.has(d.slice(d.lastIndexOf('.') + 1));
}

function toDate(value) {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value === 'number') return Number.isFinite(value) ? new Date(value) : null;
  if (typeof value !== 'string' || !value.trim()) return null;
  const d = new Date(value.trim());
  return Number.isNaN(d.getTime()) ? null : d;
}

/**
 * Registration date from an RDAP domain response (RFC 9083 `events`).
 * Returns a Date, or null when the data is missing or unusable. If a registry
 * lists several registration events, the earliest one wins.
 */
export function parseRegistrationDate(rdapJson) {
  if (!rdapJson || typeof rdapJson !== 'object' || !Array.isArray(rdapJson.events)) return null;
  let earliest = null;
  for (const ev of rdapJson.events) {
    if (!ev || typeof ev !== 'object') continue;
    const action = typeof ev.eventAction === 'string' ? ev.eventAction.trim().toLowerCase() : '';
    if (action !== 'registration') continue;
    const d = toDate(ev.eventDate);
    if (!d || d.getUTCFullYear() < 1985) continue; // the first .com was registered in 1985
    if (!earliest || d < earliest) earliest = d;
  }
  return earliest;
}

/** "17 years ago", "3 months ago", "12 days ago", "today". */
export function describeAge(registered, now) {
  const days = Math.floor((now - registered) / DAY_MS);
  if (days <= 0) return 'today';
  if (days === 1) return 'yesterday';
  if (days < 60) return `${days} days ago`;
  let months = (now.getUTCFullYear() - registered.getUTCFullYear()) * 12 + (now.getUTCMonth() - registered.getUTCMonth());
  if (now.getUTCDate() < registered.getUTCDate()) months -= 1;
  months = Math.max(1, months);
  if (months < 24) return `${months} month${months === 1 ? '' : 's'} ago`;
  const years = Math.floor(months / 12);
  return `${years} years ago`;
}

const monthYear = (d) => `${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
const fullDate = (d) => `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()}`;

/**
 * Check object for the domain's age.
 * @param {Date|string|number|null} registeredDate
 * @param {Date} [now]
 * @param {{ domain?: string, reason?: string }} [opts]  reason explains an unknown result
 */
export function domainAgeCheck(registeredDate, now = new Date(), { domain, reason } = {}) {
  const base = { id: 'domain-age', label: 'Domain age' };
  const name = domain ? `${domain} was` : 'This domain was';
  const registered = toDate(registeredDate);
  const nowDate = toDate(now) ?? new Date();

  // Missing data, or a date more than a day in the future (bad registry data).
  if (!registered || registered - nowDate > DAY_MS) {
    return {
      ...base, status: 'info',
      detail: reason || "Couldn't find when this domain was registered. Some country domains don't publish it.",
    };
  }

  const days = Math.max(0, (nowDate - registered) / DAY_MS);
  const ago = describeAge(registered, nowDate);

  if (days < 30) {
    return {
      ...base, status: 'fail', penalty: 35,
      detail: `${name} registered ${ago} (${fullDate(registered)}). Brand-new domains are one of the strongest signs of a phishing or scam site — be very careful with logins and payments.`,
    };
  }
  if (days < 180) {
    return {
      ...base, status: 'warn', penalty: 12,
      detail: `${name} registered ${ago} (${monthYear(registered)}). Newer domains are more often used for scams, so take extra care before signing in or paying.`,
    };
  }
  return { ...base, status: 'pass', detail: `Registered in ${monthYear(registered)}, ${ago}.` };
}

/**
 * Turn a cached entry ({ at, kind: 'found'|'missing'|'error', registered? })
 * into a check, or null if it has expired.
 */
export function checkFromCache(entry, now = new Date(), domain) {
  if (!entry || typeof entry !== 'object' || !Number.isFinite(entry.at)) return null;
  const ttl = entry.kind === 'found' ? RDAP_TTL_MS : entry.kind === 'missing' ? RDAP_MISSING_TTL_MS : RDAP_ERROR_TTL_MS;
  const age = now.getTime() - entry.at;
  if (age < 0 || age > ttl) return null;
  if (entry.kind === 'found') return domainAgeCheck(entry.registered, now, { domain });
  return domainAgeCheck(null, now, {
    domain,
    reason: entry.kind === 'missing'
      ? "No public registration date is available for this domain. Some country domains and hosting platforms don't publish one."
      : "Couldn't check the domain's age right now (the lookup service didn't respond). We'll try again later.",
  });
}
