// Extension auditor (background side).
// - Message 'openAudit' opens (or focuses) the audit page.
// - When the optional `management` permission is granted and the
//   `extensionAlerts` setting is on, newly installed / enabled extensions that
//   rate "high" get a notification; clicking it opens the audit page.
//
// `management` is optional, so chrome.management is undefined until the user
// grants it from the audit page. Listeners are attached synchronously at
// startup when it's already granted (so events wake the service worker), and
// on chrome.permissions.onAdded when it's granted later.
import { assessExtension, shouldSkip } from '../lib/ext-audit.js';

const AUDIT_PAGE = 'src/audit/audit.html';
const ID_PREFIX = 'shc-ext|';
const KNOWN_KEY = 'extAuditKnown'; // chrome.storage.local: { [id]: { v: version, level } }
const BASELINE_KEY = 'extAuditBaselineDone'; // set once the first silent snapshot is taken

export function register(ctx) {
  ctx.onMessage('openAudit', () => openAudit().then(() => ({ ok: true })));

  chrome.notifications?.onClicked.addListener((notificationId) => {
    if (!notificationId.startsWith(ID_PREFIX)) return;
    chrome.notifications.clear(notificationId);
    openAudit().catch(() => {});
  });

  let attached = false;
  const attach = () => {
    if (attached || !chrome.management?.onInstalled) return;
    attached = true;
    chrome.management.onInstalled.addListener((info) => { handle(ctx, info, 'installed').catch(() => {}); });
    chrome.management.onEnabled.addListener((info) => { handle(ctx, info, 'enabled').catch(() => {}); });
    chrome.management.onUninstalled.addListener((id) => { forget(id).catch(() => {}); });
    // Catch up on anything installed while the browser was closed (and set a
    // silent baseline the first time, so granting access doesn't flood alerts).
    syncKnown(ctx).catch(() => {});
  };

  try { attach(); } catch { /* management not granted */ }
  chrome.permissions?.onAdded?.addListener((perms) => {
    if (perms?.permissions?.includes('management')) {
      try { attach(); } catch { /* API not available in this context yet */ }
    }
  });
}

export async function openAudit() {
  const url = chrome.runtime.getURL(AUDIT_PAGE);
  const tabs = await chrome.tabs.query({}).catch(() => []);
  const tab = tabs.find((t) => (t.url || t.pendingUrl || '').startsWith(url));
  if (tab?.id != null) {
    await chrome.tabs.update(tab.id, { active: true });
    await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
    return;
  }
  await chrome.tabs.create({ url });
}

async function getKnown() {
  return (await chrome.storage.local.get({ [KNOWN_KEY]: {} }))[KNOWN_KEY] ?? {};
}

async function forget(id) {
  const known = await getKnown();
  if (!Object.hasOwn(known, id)) return;
  delete known[id];
  await chrome.storage.local.set({ [KNOWN_KEY]: known });
}

// Serialize read-modify-write of the known list (install + enable can fire together).
let queue = Promise.resolve();
const serial = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };

async function handle(ctx, info, event) {
  if (shouldSkip(info, chrome.runtime.id)) return;
  const alert = await serial(async () => {
    const known = await getKnown();
    const prev = known[info.id];
    // Re-enabling an extension we already know about (e.g. from the audit page) is the user's own doing.
    if (event === 'enabled' && prev) return null;
    const result = assessExtension(info);
    known[info.id] = { v: info.version ?? '', level: result.level };
    await chrome.storage.local.set({ [KNOWN_KEY]: known });
    // New extension, or an update that made it high-risk.
    const isNew = !prev;
    const becameHigh = prev && prev.level !== 'high' && prev.v !== info.version;
    return result.level === 'high' && (isNew || becameHigh) ? { result, isNew } : null;
  });
  if (!alert) return;
  const { extensionAlerts } = await ctx.getSettings();
  if (extensionAlerts) await notify(alert.result, alert.isNew);
}

async function syncKnown(ctx) {
  const list = await chrome.management.getAll();
  const alerts = await serial(async () => {
    const known = await getKnown();
    // First sync after access is granted: record everything silently. Tracked
    // explicitly, so a user with no other extensions still gets later alerts.
    const baseline = !(await chrome.storage.local.get({ [BASELINE_KEY]: false }))[BASELINE_KEY];
    const found = [];
    for (const info of list) {
      if (shouldSkip(info, chrome.runtime.id) || known[info.id]) continue;
      const result = assessExtension(info);
      known[info.id] = { v: info.version ?? '', level: result.level };
      if (!baseline && result.level === 'high') found.push(result);
    }
    await chrome.storage.local.set({ [KNOWN_KEY]: known, [BASELINE_KEY]: true });
    return found;
  });
  if (!alerts.length) return;
  const { extensionAlerts } = await ctx.getSettings();
  if (!extensionAlerts) return;
  for (const result of alerts.slice(0, 3)) await notify(result, true);
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

async function notify(result, isNew) {
  const name = clip(String(result.name ?? 'Unknown extension'), 60);
  const allSites = result.reasons.some((r) => r.id === 'all-sites');
  const prefix = isNew ? 'New extension' : 'Updated extension';
  const title = allSites ? `${prefix} can read all your sites: ${name}` : `${prefix} has risky permissions: ${name}`;
  const points = result.reasons.filter((r) => r.points > 0 && r.id !== 'all-sites').slice(0, 2).map((r) => r.label);
  await chrome.notifications.create(`${ID_PREFIX}${Date.now()}`, {
    type: 'basic',
    iconUrl: chrome.runtime.getURL('icons/icon128.png'),
    title,
    message: `${points.length ? `${points.join('. ')}.\n` : ''}Click to review your extensions.`,
  });
}
