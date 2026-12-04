// Forced-redirect rule: a page you've been on for a while suddenly sends the
// whole tab to a different site, without you clicking or typing anything.
// That's how many scam and malvertising redirects work ("You've won!",
// fake virus alerts). Instant hand-offs (link shorteners, "redirecting…"
// pages) happen right after load and are allowed, as are sign-in and payment
// redirects.
import { registrableDomain } from './domain.js';

export const SETTLE_MS = 3000; // the page must have been showing at least this long
const ACTIVITY_MS = 3000; // and you mustn't have clicked or typed within this window

/**
 * @param {object} o
 * @param {string} o.fromUrl         the page currently in the tab
 * @param {string} o.toUrl           where the tab is being sent
 * @param {string} [o.method]        HTTP method of the navigation
 * @param {string} [o.initiator]     origin that started the navigation (absent for typed URLs, bookmarks, back/forward)
 * @param {number} o.committedAt     when the current page loaded
 * @param {number|null} o.lastActivity  last click/keypress in the tab
 * @param {number} o.now
 * @param {string[]} [o.expected]    registrable domains that may redirect or be redirected to (sign-in, payment)
 * @returns {{ forced: boolean, reason?: string }}
 */
export function isForcedRedirect({ fromUrl, toUrl, method = 'GET', initiator, committedAt, lastActivity, now, expected = [] }) {
  const no = (reason) => ({ forced: false, reason });
  if (String(method).toUpperCase() !== 'GET') return no('form-post'); // auto-submitted forms (e.g. single sign-on)
  if (!initiator || !/^https?:\/\//.test(initiator)) return no('not-page-initiated'); // typed, bookmark, extension page
  let from; let to;
  try { from = new URL(fromUrl); to = new URL(toUrl); } catch { return no('bad-url'); }
  if (!/^https?:$/.test(from.protocol) || !/^https?:$/.test(to.protocol)) return no('not-web');
  const fromReg = registrableDomain(from.hostname);
  const toReg = registrableDomain(to.hostname);
  if (fromReg === toReg) return no('same-site');
  if (expected.includes(fromReg) || expected.includes(toReg)) return no('expected');
  if (!Number.isFinite(committedAt) || now - committedAt < SETTLE_MS) return no('instant-redirect');
  if (lastActivity != null && now - lastActivity < ACTIVITY_MS) return no('user-activity');
  return { forced: true, reason: 'no-user-action' };
}
