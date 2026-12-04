// Isolated world, document_start: the settings side of spam-main.js, plus
// user-activity pings for the forced-redirect guard (src/features/redirects.js).
//  - Answers spam-main.js's notification questions from the settings and the
//    per-site allow list. A held-back request shows a banner only if it came
//    right after a real click; requests on page load are held back quietly.
//  - Tells spam-main.js whether to block pop-unders on this site, and shows a
//    banner with "Open it anyway" / "Allow pop-ups here" when one is blocked.
//  - Reports clicks and key presses (throttled) so the background can tell a
//    redirect you caused from one a page forced on you.
(() => {
  if (typeof window === 'undefined' || window.__shcSpam) return;
  window.__shcSpam = true;

  const ui = globalThis.__shcUI;
  const origin = location.origin;
  const state = { notifGuard: true, popupGuard: true, notifAllowed: [], popupAllowed: [], pausedSites: [] };
  const paused = () => state.pausedSites.includes(globalThis.__shcShared.regDomain(location.hostname));
  const counts = { notifications: 0, popups: 0 };

  const send = (msg) => { try { chrome.runtime.sendMessage(msg).catch(() => {}); } catch { /* extension reloaded */ } };
  const tell = (data) => window.postMessage(data, '*');
  const sendConfig = () => tell({ __siteHealthCheck: 'spam-config', popups: state.popupGuard && !state.popupAllowed.includes(origin) && !paused() });

  const ready = chrome.storage.local.get({ ...state })
    .then((v) => { Object.assign(state, v); sendConfig(); })
    .catch(() => sendConfig());
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    for (const k of Object.keys(state)) if (changes[k]) state[k] = changes[k].newValue ?? state[k];
    sendConfig();
  });

  async function addTo(listKey) {
    const { [listKey]: list = [] } = await chrome.storage.local.get({ [listKey]: [] });
    if (!list.includes(origin)) await chrome.storage.local.set({ [listKey]: [...list, origin] });
  }

  function report() {
    send({ type: 'guard', kind: 'blocked', data: { ...counts } });
  }

  const site = location.hostname.replace(/^www\./, '');

  // The page can post the same messages spam-main.js does, so a "pop-up blocked"
  // report only counts if the user really clicked or pressed a key just before.
  // Events the page creates itself have isTrusted === false, so it can't fake this.
  const GESTURE_MS = 1500;
  let lastTrustedGesture = 0;
  const askBackground = (msg) => { try { return chrome.runtime.sendMessage(msg).catch(() => null); } catch { return Promise.resolve(null); } };

  window.addEventListener('message', async (e) => {
    if (e.source !== window || e.data?.__siteHealthCheck !== 'spam') return;
    const d = e.data;
    try {
      if (d.kind === 'notification') {
        await ready;
        const allow = !state.notifGuard || state.notifAllowed.includes(origin) || paused();
        tell({ __siteHealthCheck: 'spam-reply', id: String(d.id), allow });
        if (allow) return;
        counts.notifications++;
        report();
        // Asked without a click (on page load): hold it back quietly; the popup still counts it.
        // A click on the site's own "Turn on notifications" button still gets the banner with Allow.
        if (Date.now() - lastTrustedGesture > GESTURE_MS) return;
        ui?.banner(`notif:${origin}`, 'info', `${site} wants to send you notifications`,
          [{ text: 'Site Health Check held this request back. Scam sites use notifications to send fake virus alerts and prize offers, even when the site isn\'t open.' }],
          [{
            label: 'Allow notifications from this site',
            onClick: () => {
              addTo('notifAllowed').catch(() => {});
              tell({ __siteHealthCheck: 'spam-allow-notifications' }); // the page asks again, now with your click
            },
          }]);
      }

      if (d.kind === 'notification-result' && d.result === 'granted') {
        // The browser prompt was accepted after "Allow"; the site only notices after a reload.
        ui?.banner(`notif-granted:${origin}`, 'info', `Notifications allowed for ${site}`,
          [{ text: 'Reload the page so the site can finish turning them on.' }],
          [{ label: 'Reload the page', onClick: () => location.reload() }]);
      }

      if (d.kind === 'popup-blocked') {
        if (Date.now() - lastTrustedGesture > GESTURE_MS) return; // not from a real click: likely forged
        let target;
        try { target = new URL(String(d.url)); } catch { return; }
        if (target.protocol !== 'http:' && target.protocol !== 'https:') return;
        counts.popups++;
        report();
        // Never offer "Open it anyway" for a lookalike or impersonation site.
        const verdict = await askBackground({ type: 'urlVerdict', url: target.href });
        const risky = !verdict || (verdict.fails?.length ?? 0) > 0;
        ui?.banner(`popup:${target.hostname}`, risky ? 'fail' : 'info', risky ? 'Blocked a pop-up to a suspicious site' : 'Blocked a pop-up',
          [{ text: risky
            ? `This page tried to open ${target.hostname} in a new window. That address looks like a scam or imitation site, so it stays blocked.`
            : `This page tried to open ${target.hostname} in a new window when you clicked part of the page that isn't a link or button. That's how pop-under ads work.` }],
          risky ? [] : [
            { label: 'Open it anyway', onClick: () => { window.open(target.href, '_blank', 'noopener,noreferrer'); } },
            { label: 'Allow pop-ups on this site', onClick: () => { addTo('popupAllowed').catch(() => {}); } },
          ]);
      }
    } catch { /* never break the page */ }
  });

  // ---- Activity pings for the forced-redirect guard ----------------------------------
  let lastPing = 0;
  const ping = () => {
    const now = Date.now();
    if (now - lastPing < 800) return;
    lastPing = now;
    send({ type: 'activity' });
  };
  const onUserInput = (e) => {
    if (e.isTrusted) lastTrustedGesture = Date.now();
    ping();
  };
  for (const type of ['pointerdown', 'keydown']) window.addEventListener(type, onUserInput, { capture: true, passive: true });
  // A click inside an embedded frame (video, tweet, ad) moves focus to it without
  // the top page seeing the click, so count that as activity too.
  window.addEventListener('blur', () => { if (document.activeElement?.tagName === 'IFRAME') ping(); });
})();
