// Reverse-tabnabbing detector (background part).
//
// When tab A opens tab B, the page in B (via window.opener) or A itself (on a
// timer) can quietly send A to a fake login page while the user is reading B.
// We remember tabs that opened another tab. If such a tab changes to a
// different site while it's in the background, within 10 minutes of opening
// the child, we warn when the user switches back to it. The banner itself is
// shown by src/content/guards.js.
//
// The service worker can be suspended at any time, so tracking state lives in
// chrome.storage.session (memory-only, cleared when the browser closes).
import { registrableDomain } from '../lib/domain.js';

const STORE_KEY = 'tabnab';
const WINDOW_MS = 10 * 60 * 1000;
const RETRY_MS = 750;
const MAX_TRIES = 8;

// Sign-in and payment providers that legitimately take over the original tab
// (e.g. "Pay with PayPal" or 3-D Secure checks). Going *to* one of these isn't
// treated as tabnabbing; block mode and the lookalike check still cover fakes.
export const EXPECTED_REDIRECTS = new Set([
  'google.com', 'microsoftonline.com', 'live.com', 'apple.com', 'icloud.com', 'facebook.com', 'github.com',
  'okta.com', 'auth0.com', 'onelogin.com', 'duosecurity.com', 'login.gov',
  'paypal.com', 'stripe.com', 'checkout.com', 'adyen.com', 'braintreegateway.com', 'klarna.com',
  'afterpay.com', 'affirm.com', 'shopify.com', 'squareup.com', 'amazon.com', 'cardinalcommerce.com',
]);

export const isTabnab = (fromReg, toHost) => {
  const toReg = registrableDomain(toHost);
  return toReg !== fromReg && !EXPECTED_REDIRECTS.has(toReg);
};

const hostOf = (u) => {
  try {
    const url = new URL(u);
    return /^https?:$/.test(url.protocol) ? url.hostname : null;
  } catch { return null; }
};

export function register(ctx) {
  // { [openerTabId]: { fromHost, fromReg, at, pending: { from, to } | null } }
  let loaded = null;
  let queue = Promise.resolve();

  const load = () => (loaded ??= chrome.storage.session.get({ [STORE_KEY]: {} })
    .then((r) => (r[STORE_KEY] && typeof r[STORE_KEY] === 'object' ? r[STORE_KEY] : {}))
    .catch(() => ({})));

  // Serializes read-modify-write so overlapping tab events don't lose updates.
  function update(fn) {
    const run = queue.then(async () => {
      const openers = await load();
      const before = JSON.stringify(openers);
      const now = Date.now();
      for (const [id, e] of Object.entries(openers)) {
        // Keep a detected swap until the user returns, even past the window.
        if (!e.pending && now - e.at > WINDOW_MS) delete openers[id];
      }
      const result = await fn(openers, now);
      if (JSON.stringify(openers) !== before) await chrome.storage.session.set({ [STORE_KEY]: openers }).catch(() => {});
      return result;
    });
    queue = run.catch(() => {});
    return run;
  }

  const enabled = async () => {
    try { return (await ctx.getSettings()).tabnabGuard !== false; } catch { return true; }
  };

  chrome.tabs.onCreated.addListener((tab) => {
    if (tab.openerTabId == null) return;
    const openerId = tab.openerTabId;
    enabled().then(async (on) => {
      if (!on) return;
      const opener = await chrome.tabs.get(openerId).catch(() => null);
      const fromHost = hostOf(opener?.url || opener?.pendingUrl);
      if (!fromHost) return;
      await update((openers, now) => {
        const prev = openers[openerId];
        if (prev?.pending) return; // already swapped; keep the original "from"
        openers[openerId] = { fromHost, fromReg: registrableDomain(fromHost), at: now, pending: null };
      });
    }).catch(() => {});
  });

  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!changeInfo.url) return;
    const toHost = hostOf(changeInfo.url);
    update((openers) => {
      const e = openers[tabId];
      if (!e) return;
      if (tab.active) { delete openers[tabId]; return; } // the user is looking at it
      if (!toHost) return; // e.g. about:blank on the way somewhere
      if (!isTabnab(e.fromReg, toHost)) e.pending = null; // same site, or an expected sign-in / payment redirect
      else e.pending = { from: e.fromHost, to: toHost };
    }).catch(() => {});
  });

  chrome.tabs.onActivated.addListener(({ tabId }) => {
    update((openers) => {
      const e = openers[tabId];
      if (!e?.pending) return null;
      delete openers[tabId]; // warn once
      return e.pending;
    }).then(async (pending) => {
      if (pending && await enabled()) warn(tabId, pending, 1);
    }).catch(() => {});
  });

  chrome.tabs.onRemoved.addListener((tabId) => {
    update((openers) => { delete openers[tabId]; }).catch(() => {});
  });

  // The new page may still be loading when the user switches back, so retry
  // until guards.js is there to receive the message.
  function warn(tabId, { from, to }, attempt) {
    const retry = () => {
      if (attempt < MAX_TRIES) setTimeout(() => warn(tabId, { from, to }, attempt + 1), RETRY_MS);
    };
    chrome.tabs.sendMessage(tabId, { type: 'tabnab-warning', from, to }, { frameId: 0 })
      .then((r) => { if (!r?.ok) retry(); }, retry); // guards.js answers { ok: true }
  }
}
