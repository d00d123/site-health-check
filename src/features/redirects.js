// Forced-redirect guard (setting `redirectGuard`). When a page you've been on
// for a few seconds sends the whole tab to another site without any click or
// key press from you, the tab is sent to a warning page instead, where you can
// go back or continue. Decision logic: src/lib/redirects.js.
import { isForcedRedirect } from '../lib/redirects.js';
import { blockReasons, registrableDomain } from '../lib/domain.js';
import { EXPECTED_REDIRECTS } from './tabnab.js';

const WARNING_PAGE = 'src/warning/warning.html';

const STAY_MS = 10 * 60 * 1000;

export function register(ctx) {
  const activity = new Map(); // tabId -> last click/keypress (ms)
  // tabId -> { origin, until }: the user chose "Go back" to this page, so if it
  // forces another redirect, the warning says it keeps doing it and offers to close the tab.
  const stayed = new Map();

  ctx.onMessage('activity', (msg, sender) => {
    if (sender.tab?.id != null && sender.frameId === 0) activity.set(sender.tab.id, Date.now());
    return { ok: true };
  });

  // From the warning page: the user went back to `from`.
  ctx.onMessage('redirectStayed', (msg, sender) => {
    if (!sender.url?.startsWith(chrome.runtime.getURL('')) || sender.tab?.id == null) return { ok: false };
    let origin;
    try { origin = new URL(String(msg.from)).origin; } catch { return { ok: false }; }
    stayed.set(sender.tab.id, { origin, until: Date.now() + STAY_MS });
    return { ok: true };
  });

  chrome.tabs.onRemoved.addListener((tabId) => { activity.delete(tabId); stayed.delete(tabId); });

  chrome.webRequest.onBeforeRequest.addListener((d) => {
    if (d.type !== 'main_frame' || d.tabId < 0 || d.frameId !== 0) return;
    check(d).catch(() => {});
  }, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] });

  async function check(d) {
    const [settings, trusted, paused, state] = await Promise.all([ctx.getSettings(), ctx.getTrusted(), ctx.getPaused(), ctx.getState(d.tabId)]);
    if (!settings.redirectGuard || !state?.live || !state.url) return;
    try { if (paused.includes(registrableDomain(new URL(state.url).hostname))) return; } catch { return; }
    // No page scan means our content scripts aren't running here (e.g. Chrome's PDF
    // viewer), so clicks can't be seen; don't mistake a clicked link for a forced redirect.
    if (!state.page) return;
    if (blockReasons(d.url).length) return; // block mode already handles impersonation sites
    const toReg = (() => { try { return registrableDomain(new URL(d.url).hostname); } catch { return null; } })();
    if (toReg && trusted.includes(toReg)) return;

    const decision = isForcedRedirect({
      fromUrl: state.url,
      toUrl: d.url,
      method: d.method,
      initiator: d.initiator,
      committedAt: state.committedAt,
      lastActivity: activity.get(d.tabId) ?? null,
      now: Date.now(),
      expected: [...EXPECTED_REDIRECTS],
    });
    if (!decision.forced) return;

    const stay = stayed.get(d.tabId);
    const repeat = !!stay && stay.until > Date.now() && stay.origin === new URL(state.url).origin;
    const url = chrome.runtime.getURL(`${WARNING_PAGE}?kind=redirect&from=${encodeURIComponent(state.url)}&to=${encodeURIComponent(d.url)}${repeat ? '&repeat=1' : ''}`);
    await chrome.tabs.update(d.tabId, { url });
  }
}
