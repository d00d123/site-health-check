// Isolated-world content script (document_start): formjacking bridge.
// Validates the snapshots posted by main-world.js (MAIN world), respects the
// `formjackGuard` setting, reports { type: 'guard', kind: 'formjack', data } to
// the background, and shows an urgent banner when a typed card number or
// password is sent to another site. Third-party listeners alone are only
// reported (many payment and analytics tools listen to inputs), never bannered.
// Messages can be forged by the page, so everything is re-validated; typed
// values never reach this script, only kinds and hosts.
(() => {
  const { regDomain } = globalThis.__shcShared; // from shared.js
  const { CARD, sanitizeFormjack, exfilSeverity } = globalThis.__shcFormjackCore; // from formjack-core.js
  // ---- Pure helpers (no DOM; exported for Node unit tests when there's no window) ----

  /** Validated, size-capped data from one MAIN-world snapshot (or null). Only other sites count. */
  function sanitize(msg, pageHost) {
    const f = sanitizeFormjack(msg);
    if (!f) return null;
    const pageReg = regDomain(pageHost);
    const other = (h) => regDomain(h) !== pageReg;
    return {
      ...f,
      listeners: f.listeners.filter((l) => other(l.scriptHost)).slice(0, 8),
      exfil: f.exfil.filter((e) => other(e.destHost)).slice(0, 8)
        .map((e) => ({ ...e, firstParty: !e.scriptHost || !other(e.scriptHost) })),
    };
  }

  /** Banner text for a leak the report rates critical, else null. */
  function bannerFor(e) {
    if (exfilSeverity(e) !== 'critical') return null;
    const card = e.fieldKinds.filter((k) => CARD.has(k));
    return card.length
      ? { title: 'Card skimmer on this page', text: `This page sent what you typed in the ${card.join(' and ')} field to ${e.destHost}. This is how card skimmers work.` }
      : { title: 'Your password was sent to another site', text: `This page sent what you typed in the password field to ${e.destHost}. This is how password stealers work.` };
  }

  const helpers = { sanitize, bannerFor, regDomain };
  if (typeof window === 'undefined') { globalThis.__shcFormjackBridge = helpers; return; } // Node tests

  // ---- Everything below runs in the page --------------------------------------
  if (window.__shcFormjackLoaded) return;
  window.__shcFormjackLoaded = true;

  let enabled = true;
  let latest = null; // last validated snapshot
  const exfilSeen = new Map(); // key -> exfil entry (kept even if a later, forged snapshot omits it)

  const send = (msg) => {
    try { chrome.runtime.sendMessage(msg).catch(() => {}); } catch { /* extension reloaded */ }
  };
  let lastSent = '';
  function report(data) {
    const json = JSON.stringify(data);
    if (json === lastSent) return;
    lastSent = json;
    send({ type: 'guard', kind: 'formjack', data });
  }

  function publish() {
    if (!enabled) { report(null); return; }
    if (!latest) return;
    const exfil = [...exfilSeen.values()].slice(0, 8);
    if (!latest.sensitiveFields && !latest.fieldKinds.length && !exfil.length) return;
    report({ ...latest, exfil });
    for (const e of exfil) {
      const b = bannerFor(e);
      if (!b) continue;
      const parts = [{ text: b.text }];
      if (e.scriptHost && e.scriptHost !== e.destHost) parts.push({ label: 'Sent by code from', value: e.scriptHost });
      parts.push({ text: "Don't enter payment or login details here. Pay or sign in somewhere you trust, and tell the site." });
      try { globalThis.__shcUI?.banner(`formjack:${e.destHost}:${e.fieldKinds.join(',')}`, 'fail', b.title, parts); } catch { /* ignore */ }
    }
  }

  chrome.storage.local.get({ formjackGuard: true }).then((v) => { enabled = v.formjackGuard !== false; publish(); }).catch(() => {});
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !changes.formjackGuard) return;
    enabled = changes.formjackGuard.newValue !== false;
    publish();
  });

  window.addEventListener('message', (ev) => {
    try {
      if (ev.source !== window || ev.data?.__siteHealthCheck !== 'formjack') return;
      const data = sanitize(ev.data, location.hostname);
      if (!data) return;
      for (const e of data.exfil) {
        const key = `${e.destHost}|${e.channel}|${e.fieldKinds.join(',')}`;
        if (!exfilSeen.has(key) && exfilSeen.size < 8) exfilSeen.set(key, e);
      }
      latest = data;
      publish();
    } catch { /* never break the page */ }
  });
})();
