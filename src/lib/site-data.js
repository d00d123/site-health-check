// What "this site's stored data" means when clearing it with chrome.browsingData.
// Cookies are handled separately (chrome.cookies, store-aware, whole registrable
// domain). Storage is scoped per origin in Chrome and per hostname in Firefox, and
// neither can list every subdomain that holds data, so we cover the page's own
// origin plus the bare and www. forms of its domain, over both http and https.

/** Chrome: browsingData data types that honour an `origins` filter. */
export const CHROME_STORAGE_TYPES = {
  localStorage: true,
  indexedDB: true,
  cacheStorage: true,
  serviceWorkers: true,
  fileSystems: true,
  cache: true, // HTTP cache
};

/** Firefox: hostname filtering is reliably supported for these types. */
export const FIREFOX_STORAGE_TYPES = ['localStorage', 'indexedDB', 'serviceWorkers'];

const unbracket = (h) => String(h).replace(/^\[|\]$/g, '');

/** Origins to clear for a page (Chrome `origins` filter). */
export function siteOrigins(pageUrl, registrable) {
  const u = new URL(pageUrl);
  const hosts = new Set([u.hostname, registrable, `www.${registrable}`].filter(Boolean));
  const origins = new Set([u.origin]);
  for (const host of hosts) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(registrable) && host.startsWith('www.')) continue; // no www. for IPs
    for (const scheme of ['https', 'http']) origins.add(`${scheme}://${host}${u.port && host === u.hostname ? `:${u.port}` : ''}`);
  }
  return [...origins];
}

/** Hostnames to clear for a page (Firefox `hostnames` filter). */
export function siteHostnames(pageUrl, registrable) {
  const host = unbracket(new URL(pageUrl).hostname);
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(registrable) || registrable.includes(':');
  return [...new Set([host, registrable, ...(isIp ? [] : [`www.${registrable}`])])];
}
