// System notification when a site you've visited before gets less safe
// (its safety verdict drops). At most one per site per visit.
import { isRegression } from '../lib/history.js';

const ID_PREFIX = 'shc-regress|';
const SEEN_PREFIX = 'notified:'; // chrome.storage.session: host -> visit key we already notified for

/** "Safety Safe → Be careful, new tracker: Hotjar, Content-Security-Policy got worse" */
function describeRegression(changes = []) {
  const parts = [];
  const grade = changes.find((c) => c.kind === 'grade-down');
  if (grade) parts.push(`safety ${grade.from} → ${grade.to}`);
  const trackers = changes.filter((c) => c.kind === 'new-tracker').map((c) => c.label);
  if (trackers.length) parts.push(`new tracker${trackers.length > 1 ? 's' : ''}: ${trackers.slice(0, 3).join(', ')}${trackers.length > 3 ? '…' : ''}`);
  const worse = changes.filter((c) => c.kind === 'worse').map((c) => c.label);
  if (worse.length) parts.push(worse.length > 2 ? `${worse.length} checks got worse` : `${worse.join(', ')} got worse`);
  const text = parts.join(', ');
  return text ? text[0].toUpperCase() + text.slice(1) : 'Something changed since your last visit.';
}

export function register(ctx) {
  const seen = new Map(); // host -> visit key, so back-to-back reports don't race

  ctx.onReport((report, { tabId, settings }) => {
    if (report.paused) return;
    if (!settings?.notifications || !settings.history) return;
    const history = report?.history;
    if (!report.host || !isRegression(history)) return;
    // The "previous visit" timestamp stays fixed for the whole current visit
    // (the last visit's own timestamp is refreshed on every report), so it
    // identifies this visit.
    const visitKey = history.previousVisit ?? history.visits?.at(0)?.t;
    if (visitKey == null || seen.get(report.host) === visitKey) return;
    seen.set(report.host, visitKey);
    notify(report, tabId, visitKey).catch(() => {});
  });

  chrome.notifications.onClicked.addListener((notificationId) => {
    if (!notificationId.startsWith(ID_PREFIX)) return;
    chrome.notifications.clear(notificationId);
    const tabId = Number(notificationId.split('|')[1]);
    if (!Number.isInteger(tabId) || tabId < 0) return;
    chrome.tabs.get(tabId).then((tab) => {
      chrome.tabs.update(tabId, { active: true }).catch(() => {});
      chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
    }, () => { /* tab was closed */ });
  });
}

async function notify(report, tabId, visitKey) {
  const key = SEEN_PREFIX + report.host;
  if ((await chrome.storage.session.get(key))[key] === visitKey) return; // service worker restarted
  await chrome.storage.session.set({ [key]: visitKey });
  await chrome.notifications.create(`${ID_PREFIX}${tabId}|${Date.now()}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title: `${report.host} got less secure`,
    message: `${describeRegression(report.history.changes)}\nClick to view the tab.`,
  });
}
