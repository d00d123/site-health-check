// Extension auditor: rates how much an installed browser extension can see and
// do, from a chrome.management.ExtensionInfo-like object. Pure functions only
// (no browser APIs). Higher score = more access / more risk.
//
// The score is about *capability*, not intent: a trusted password manager also
// gets "high" because it can read every site. The audit page words this as
// "make sure you trust these", not "this is malware".

const LEVELS = ['high', 'medium', 'low'];
const HIGH_AT = 60;
const MEDIUM_AT = 20;
const RECENT_MS = 7 * 24 * 60 * 60 * 1000;

// Update servers of the official stores (Chrome Web Store, Edge Add-ons, Opera, Firefox AMO).
const STORE_UPDATE_HOSTS = new Set([
  'clients2.google.com', 'update.googleapis.com', 'clients2.googleusercontent.com',
  'edge.microsoft.com', 'extension-updates.opera.com',
  'addons.mozilla.org', 'versioncheck.addons.mozilla.org', 'versioncheck-bg.addons.mozilla.org',
]);

// API permissions worth mentioning. `key` becomes the reason id (named `key`,
// not `id`, so they aren't mistaken for report check ids).
// `points` is the base weight; some depend on whether the extension can also
// read every site (`all`).
const API_RULES = [
  {
    key: 'debugger', perms: ['debugger'], points: 45, label: 'Can take full control of your tabs',
    detail: 'The debugger permission lets it read and change anything in a tab, even passwords as you type them. Very few extensions need this.',
  },
  {
    key: 'proxy', perms: ['proxy'], points: 25, label: 'Can reroute your internet traffic',
    detail: 'It can send your browsing through a server of its choice. Normal for VPN extensions; risky for anything else.',
  },
  {
    key: 'management', perms: ['management'], points: 20, label: 'Can control your other extensions',
    detail: 'It can turn off or remove other extensions, including security tools.',
  },
  {
    key: 'cookies', perms: ['cookies'],
    points: (all) => (all ? 25 : 10),
    label: (all) => (all ? 'Can read your login cookies on every site' : 'Can read some login cookies'),
    detail: 'Cookies keep you signed in. Anyone who copies them can get into your accounts without your password.',
  },
  {
    key: 'web-request', perms: ['webRequest', 'webRequestBlocking'],
    points: (all, perms) => (perms.has('webRequestBlocking') ? 15 : 10),
    label: (all, perms) => (perms.has('webRequestBlocking') ? 'Can watch and change your web traffic' : 'Can watch your web traffic'),
    detail: 'It can see the address of everything your browser loads on the sites it has access to.',
  },
  {
    key: 'response-filter', perms: ['webRequestFilterResponse'], points: 15, label: 'Can rewrite pages as they load',
    detail: 'It can change the content of pages before you see them.',
  },
  {
    key: 'clipboard-read', perms: ['clipboardRead'], points: 15, label: 'Can read your clipboard',
    detail: 'It can see what you copy, like passwords, codes or bank details.',
  },
  {
    key: 'history', perms: ['history'], points: 15, label: 'Can read your browsing history',
    detail: "It can see every site you've visited, and delete entries.",
  },
  {
    key: 'native-messaging', perms: ['nativeMessaging'], points: 15, label: 'Talks to a program on your computer',
    detail: 'It can exchange data with an app installed outside the browser. Normal for password managers and similar apps.',
  },
  {
    key: 'capture', perms: ['desktopCapture', 'tabCapture'], points: 15, label: 'Can record your screen or tabs',
    detail: 'It can capture what is shown on your screen or in a tab.',
  },
  {
    key: 'tabs', perms: ['tabs'],
    points: (all) => (all ? 10 : 5),
    label: (all) => (all ? 'Can follow you from tab to tab' : 'Can see which sites you have open'),
    detail: (all) => (all
      ? 'It can see the address and title of every tab, and together with access to all sites, read them too.'
      : 'It can see the address and title of every open tab.'),
  },
  {
    key: 'blocking-rules', perms: ['declarativeNetRequest', 'declarativeNetRequestWithHostAccess'],
    requiresAll: true, points: 10, label: 'Can block or redirect pages',
    detail: 'It can stop parts of pages from loading or send you to a different address. Normal for ad blockers.',
  },
  {
    key: 'scripting', perms: ['scripting'], points: 5, label: 'Can run its own code on pages',
    detail: 'It can add scripts to the sites it has access to.',
  },
  {
    key: 'privacy', perms: ['privacy'], points: 10, label: 'Can change your privacy settings',
    detail: 'It can turn browser privacy protections on or off.',
  },
  {
    key: 'content-settings', perms: ['contentSettings'], points: 10, label: 'Can change site permissions',
    detail: 'It can allow or block things like your camera, microphone or pop-ups for websites.',
  },
  {
    key: 'downloads', perms: ['downloads'], points: 5, label: 'Can manage your downloads',
    detail: 'It can start, open or delete downloads.',
  },
  {
    key: 'web-navigation', perms: ['webNavigation'], points: 5, label: 'Is told every time you open a page',
    detail: 'It gets the address of every page you go to.',
  },
  {
    key: 'browsing-data', perms: ['browsingData'], points: 5, label: 'Can clear your browsing data',
    detail: 'It can delete your history, cookies and saved data.',
  },
  {
    key: 'top-sites', perms: ['topSites'], points: 5, label: 'Can see your most-visited sites',
    detail: 'It can read the list of sites you visit most.',
  },
];

const val = (v, ...args) => (typeof v === 'function' ? v(...args) : v);

/** Classify a host match pattern: { all: true } | { host } | null. */
export function parseHostPattern(pattern) {
  if (typeof pattern !== 'string') return null;
  if (pattern === '<all_urls>') return { all: true };
  const m = /^([a-z*-]+):\/\/([^/]*)(\/.*)?$/i.exec(pattern.trim());
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const host = m[2].toLowerCase().replace(/:\d+$/, '');
  if (scheme === 'file') return null; // local files need a separate switch in the browser
  const web = scheme === '*' || scheme === 'http' || scheme === 'https';
  if (host === '*' || host === '') return web ? { all: true } : null;
  return { host: host.replace(/^\*\./, '') };
}

/** { all, hosts } from an extension's host permissions. */
export function hostAccess(patterns = []) {
  let all = false;
  const hosts = new Set();
  for (const p of Array.isArray(patterns) ? patterns : []) {
    const r = parseHostPattern(p);
    if (r?.all) all = true;
    else if (r?.host) hosts.add(r.host);
  }
  return { all, hosts: [...hosts] };
}

function updateHost(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return null; }
}

/** Not an extension worth auditing: themes, hosted apps (bookmarks), and ourselves. */
export function shouldSkip(info, selfId) {
  if (!info || typeof info !== 'object') return true;
  if (selfId && info.id === selfId) return true;
  return info.type === 'theme' || info.type === 'hosted_app';
}

function levelFor(score, forceHigh = false) {
  if (forceHigh || score >= HIGH_AT) return 'high';
  return score >= MEDIUM_AT ? 'medium' : 'low';
}

/**
 * @param {object} info chrome.management.ExtensionInfo-like
 *   (id, name, permissions, hostPermissions, installType, mayDisable, enabled, updateUrl;
 *   optional installedAt timestamp if the caller tracks it)
 * @param {number} [now]
 * @returns {{ id, name, level: 'high'|'medium'|'low', score: number, reasons: {id,label,detail,points}[] }}
 */
export function assessExtension(info = {}, now = Date.now()) {
  const perms = new Set(Array.isArray(info.permissions) ? info.permissions : []);
  const { all, hosts } = hostAccess(info.hostPermissions);
  const reasons = [];
  const add = (id, points, label, detail) => reasons.push({ id, label, detail, points });
  let forceHigh = false;

  // Site access
  if (all) {
    add('all-sites', 30, 'Can read and change every website',
      'It can see everything on every page you open, including what you type, and change what pages show.');
  } else if (hosts.length) {
    const shown = hosts.slice(0, 3).join(', ');
    const more = hosts.length > 3 ? ` and ${hosts.length - 3} more` : '';
    add('some-sites', Math.min(15, 3 + hosts.length * 2),
      hosts.length === 1 ? 'Can read and change one website' : `Can read and change ${hosts.length} websites`,
      `Only on ${shown}${more}.`);
  }

  // Powerful APIs
  for (const rule of API_RULES) {
    if (!rule.perms.some((p) => perms.has(p))) continue;
    if (rule.requiresAll && !all) continue;
    add(rule.key, val(rule.points, all, perms), val(rule.label, all, perms), val(rule.detail, all, perms));
  }
  if (perms.has('debugger')) forceHigh = true;

  // Combinations
  const traffic = perms.has('webRequest') || perms.has('webRequestBlocking');
  if (all && perms.has('cookies') && traffic) {
    forceHigh = true;
    add('session-hijack', 30, 'Has everything needed to take over your accounts',
      'Reading every site, your login cookies and your web traffic together is exactly how account-stealing extensions work. Keep it only if you fully trust who made it.');
  }

  // Where it came from
  const offStore = info.installType === 'development' || info.installType === 'sideload';
  if (info.installType === 'sideload') {
    add('sideloaded', 25, 'Added by another program, not from a store',
      'A program on your computer installed it instead of you getting it from an extension store. Adware often gets in this way.');
  } else if (info.installType === 'development') {
    add('developer-mode', 15, 'Installed by hand, not from a store',
      "It was loaded in developer mode. That's normal if you build extensions yourself; otherwise, be careful.");
  }
  const upHost = info.updateUrl ? updateHost(info.updateUrl) : null;
  if (info.updateUrl && info.installType !== 'development' && !STORE_UPDATE_HOSTS.has(upHost)) {
    add('off-store-updates', 15, 'Updates itself from its own server',
      `New versions come from ${upHost || 'an unknown address'}, not from a store that reviews extensions.`);
  }
  if (offStore && all) forceHigh = true;
  if (offStore && perms.has('management')) {
    add('unknown-controller', 15, 'Unknown source that can switch off other extensions',
      'Extensions that arrive outside a store and can disable others sometimes do it to turn off security tools.');
  }

  // Notes (no points): context, not risk.
  if (info.installType === 'admin' || info.mayDisable === false) {
    add('managed', 0, 'Installed by your organization',
      "Your organization or a program on this device manages it, so you can't turn it off or remove it here. Ask whoever looks after this device if you have questions.");
  }
  if (Number.isFinite(info.installedAt) && now - info.installedAt >= 0 && now - info.installedAt < RECENT_MS) {
    add('recent', 0, 'Installed in the last week', 'If you don\'t remember adding it, check it carefully.');
  }
  if (info.enabled === false) {
    add('disabled', 0, 'Turned off', "It can't do anything while it's off. If you don't need it, you can remove it.");
  }

  const raw = reasons.reduce((n, r) => n + r.points, 0);
  const score = Math.min(100, raw);
  reasons.sort((a, b) => b.points - a.points);
  return { id: info.id, name: info.name ?? info.id ?? 'Unknown extension', level: levelFor(raw, forceHigh), score, reasons };
}

/** Assess a whole getAll() list: skips themes / ourselves, sorted riskiest first. */
export function auditExtensions(list = [], { selfId, now = Date.now() } = {}) {
  const rank = { high: 0, medium: 1, low: 2 };
  return (Array.isArray(list) ? list : [])
    .filter((info) => !shouldSkip(info, selfId))
    .map((info) => ({ info, ...assessExtension(info, now) }))
    .sort((a, b) => rank[a.level] - rank[b.level] || b.score - a.score
      || Number(b.info.enabled !== false) - Number(a.info.enabled !== false)
      || String(a.name).localeCompare(String(b.name)));
}

/** Counts by level: { high, medium, low, total }. */
export function summarize(list = []) {
  const out = { high: 0, medium: 0, low: 0, total: 0 };
  for (const a of Array.isArray(list) ? list : []) {
    if (!LEVELS.includes(a?.level)) continue;
    out[a.level]++;
    out.total++;
  }
  return out;
}

/** URL of the largest icon from ExtensionInfo.icons, or null. */
export function largestIcon(icons) {
  if (!Array.isArray(icons) || !icons.length) return null;
  const best = icons.filter((i) => i && typeof i.url === 'string')
    .reduce((a, b) => ((b.size ?? 0) > (a?.size ?? -1) ? b : a), null);
  return best?.url ?? null;
}

/** Browser page with an extension's details. Firefox has one page for all add-ons. */
export function detailsUrl(id, { firefox = false } = {}) {
  return firefox ? 'about:addons' : `chrome://extensions/?id=${encodeURIComponent(id)}`;
}
