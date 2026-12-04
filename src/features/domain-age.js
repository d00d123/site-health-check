// Domain age (opt-in, setting `domainAge`): looks up when the site's domain was
// registered via RDAP at rdap.org, which redirects to the registry's server.
// Brand-new domains are one of the strongest phishing signals.
// Only the registrable domain (e.g. "example.com") is sent — never the full URL.
import { registrableDomain, isLocalHost, isIpAddress, BRANDS } from '../lib/domain.js';
import {
  rdapUrl, isLookupCandidate, parseRegistrationDate, checkFromCache, RDAP_CACHE_PREFIX,
} from '../lib/rdap.js';

const TIMEOUT_MS = 4000;
const OFFICIAL = new Map(BRANDS.flatMap((b) => b.domains.map((d) => [d, b.name])));
const inflight = new Map(); // domain -> Promise<cache entry>

async function readCache(k) {
  try {
    const { [k]: entry } = await chrome.storage.local.get(k);
    return entry ?? null;
  } catch {
    return null;
  }
}

async function fetchEntry(domain) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(rdapUrl(domain), {
      credentials: 'omit',
      redirect: 'follow',
      referrerPolicy: 'no-referrer',
      headers: { Accept: 'application/rdap+json, application/json' },
      signal: controller.signal,
    });
    if (res.status === 404 || res.status === 400) {
      res.body?.cancel().catch(() => {});
      return { at: Date.now(), kind: 'missing' };
    }
    if (!res.ok) {
      res.body?.cancel().catch(() => {});
      return { at: Date.now(), kind: 'error' };
    }
    const date = parseRegistrationDate(await res.json());
    return date
      ? { at: Date.now(), kind: 'found', registered: date.toISOString() }
      : { at: Date.now(), kind: 'missing' };
  } catch {
    return { at: Date.now(), kind: 'error' }; // offline, timeout, bad JSON
  } finally {
    clearTimeout(timer);
  }
}

/** Cached lookup; concurrent calls for the same domain share one request. */
function lookup(domain) {
  if (inflight.has(domain)) return inflight.get(domain);
  const k = RDAP_CACHE_PREFIX + domain;
  const run = (async () => {
    const cached = await readCache(k);
    if (cached && checkFromCache(cached, new Date(), domain)) return cached;
    const entry = await fetchEntry(domain);
    try { await chrome.storage.local.set({ [k]: entry }); } catch { /* storage full or unavailable */ }
    return entry;
  })().finally(() => inflight.delete(domain));
  inflight.set(domain, run);
  return run;
}

export async function domainAgeHook({ url, settings }) {
  try {
    if (!settings?.domainAge) return null;
    const host = new URL(url).hostname.toLowerCase();
    if (!host || isLocalHost(host) || isIpAddress(host)) return null;
    const domain = registrableDomain(host);
    if (!isLookupCandidate(domain)) return null;

    if (OFFICIAL.has(domain)) {
      // No need to send well-known brands' domains anywhere.
      return {
        section: 'phishing',
        checks: [{ id: 'domain-age', label: 'Domain age', status: 'pass', detail: `${domain} is a long-established domain of a well-known brand.` }],
      };
    }

    const entry = await lookup(domain);
    const check = checkFromCache(entry, new Date(), domain);
    return check ? { section: 'phishing', checks: [check] } : null;
  } catch {
    return null; // never break the report
  }
}

export function register(ctx) {
  ctx.addInputHook(domainAgeHook);
}
