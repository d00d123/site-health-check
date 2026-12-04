// "Clear site data" (popup). Always removes every cookie for the current tab's
// site, i.e. its registrable domain and all subdomains, in the tab's own cookie
// store (incognito, Firefox containers), using the existing `cookies` permission.
// Optionally also removes stored data (local storage, IndexedDB, Cache Storage,
// service workers, file systems, HTTP cache) through `browsingData`, an optional
// permission the user grants once in Settings. Only extension pages may call this.
import { registrableDomain } from '../lib/domain.js';
import { cookieRemovalUrl } from '../lib/cookies.js';
import { CHROME_STORAGE_TYPES, FIREFOX_STORAGE_TYPES, siteOrigins, siteHostnames } from '../lib/site-data.js';

const fromExtensionPage = (sender) => !!sender?.url?.startsWith(chrome.runtime.getURL(''));
const isFirefox = () => chrome.runtime.getURL('').startsWith('moz-extension:');

async function storeIdFor(tab) {
  if (tab.cookieStoreId) return tab.cookieStoreId; // Firefox
  try {
    const stores = await chrome.cookies.getAllCookieStores();
    return stores.find((s) => s.tabIds?.includes(tab.id))?.id;
  } catch {
    return undefined;
  }
}

/** The tab's site and its cookies. Throws for non-website tabs. */
export async function siteCookies(tabId) {
  const tab = await chrome.tabs.get(tabId);
  const url = new URL(tab.url ?? '');
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('Not a website');
  const domain = registrableDomain(url.hostname.replace(/^\[|\]$/g, ''));
  const storeId = await storeIdFor(tab);
  const cookies = await chrome.cookies.getAll({ domain, ...(storeId ? { storeId } : {}) });
  return { tab, url, domain, cookies };
}

export async function hasStoragePermission() {
  try { return await chrome.permissions.contains({ permissions: ['browsingData'] }); } catch { return false; }
}

async function removeCookies(cookies) {
  const results = await Promise.all(cookies.map((c) => chrome.cookies.remove({
    url: cookieRemovalUrl(c),
    name: c.name,
    storeId: c.storeId,
    ...(c.partitionKey ? { partitionKey: c.partitionKey } : {}),
  }).catch(() => null)));
  const removed = results.filter(Boolean).length;
  return { removed, failed: cookies.length - removed };
}

async function removeStoredData(url, domain) {
  if (isFirefox()) {
    // Firefox filters by hostname; try each type on its own so one unsupported type doesn't block the rest.
    const hostnames = siteHostnames(url.href, domain);
    for (const type of FIREFOX_STORAGE_TYPES) {
      try { await chrome.browsingData.remove({ hostnames }, { [type]: true }); } catch { /* not supported here */ }
    }
    return;
  }
  await chrome.browsingData.remove({ origins: siteOrigins(url.href, domain) }, CHROME_STORAGE_TYPES);
}

export function register(ctx) {
  ctx.onMessage('siteCookies', async (msg, sender) => {
    if (!fromExtensionPage(sender)) return { error: 'Not allowed' };
    const { domain, cookies } = await siteCookies(msg.tabId);
    return { domain, count: cookies.length, storagePermission: await hasStoragePermission() };
  });

  // Cookies, plus stored data when asked and permitted.
  ctx.onMessage('clearSiteData', async (msg, sender) => {
    if (!fromExtensionPage(sender)) return { error: 'Not allowed' };
    const { url, domain, cookies } = await siteCookies(msg.tabId);
    const result = { domain, ...(await removeCookies(cookies)), storage: 'skipped' };
    if (msg.includeStorage) {
      if (!(await hasStoragePermission()) || !chrome.browsingData) {
        result.storage = 'no-permission';
      } else {
        try {
          await removeStoredData(url, domain);
          result.storage = 'cleared';
        } catch (e) {
          result.storage = 'failed';
          result.storageError = String(e?.message || e);
        }
      }
    }
    return result;
  });
}
