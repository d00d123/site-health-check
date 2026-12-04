// Extension audit page. Lists installed extensions grouped by how much they
// can see and do (src/lib/ext-audit.js), with Disable / Enable, Remove and
// Details buttons. Needs the optional `management` permission, which is only
// requested from the "Grant access" click. Outside the extension it renders a
// demo list (add ?state=grant to preview the permission screen).
//
// Extension names, descriptions and update hosts are third-party strings:
// they're only ever rendered with textContent.
import { auditExtensions, summarize, largestIcon, detailsUrl } from '../lib/ext-audit.js';

const $ = (id) => document.getElementById(id);
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;
const isFirefox = location.protocol === 'moz-extension:';
const PERM = { permissions: ['management'] };

const GROUPS = {
  high: {
    title: 'Can see a lot',
    text: 'These can read or change what you do on websites. Keep them only if you know and trust who made them.',
  },
  medium: {
    title: 'Some access',
    text: 'These can do more than most extensions. Usually fine if you installed them on purpose.',
  },
  low: {
    title: 'Little access',
    text: "These can't see much of what you do. Nothing to worry about.",
  },
};
const LEVEL_LABEL = { high: 'Lots of access', medium: 'Some access', low: 'Little access' };

// ---- Status line ---------------------------------------------------------------
let statusTimer = null;
function announce(text, ms = 4000) {
  clearTimeout(statusTimer);
  $('status').textContent = text;
  if (ms) statusTimer = setTimeout(() => { $('status').textContent = ''; }, ms);
}

// ---- Data source: real browser or demo ---------------------------------------------
const demo = isExtension ? null : makeDemo();

const api = isExtension ? {
  hasAccess: () => chrome.permissions.contains(PERM).catch(() => false),
  getAll: () => chrome.management.getAll(),
  setEnabled: (id, on) => chrome.management.setEnabled(id, on),
  uninstall: (id) => chrome.management.uninstall(id, { showConfirmDialog: true }),
  selfId: chrome.runtime.id,
} : {
  hasAccess: async () => new URLSearchParams(location.search).get('state') !== 'grant',
  getAll: async () => demo.list.map((x) => ({ ...x })),
  setEnabled: async (id, on) => { demo.list.find((x) => x.id === id).enabled = on; },
  uninstall: async (id) => { demo.list = demo.list.filter((x) => x.id !== id); },
  selfId: 'demo-self',
};

// ---- Rendering -------------------------------------------------------------------
const GLYPH = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 4a2 2 0 1 1 4 0v2h4a1 1 0 0 1 1 1v4h-2a2 2 0 1 0 0 4h2v4a1 1 0 0 1-1 1h-4v-2a2 2 0 1 0-4 0v2H6a1 1 0 0 1-1-1v-4h2a2 2 0 1 0 0-4H5V7a1 1 0 0 1 1-1h4z"/></svg>';

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('data-') || k.startsWith('aria-')) node.setAttribute(k, v);
    else node[k] = v;
  }
  node.append(...children.filter(Boolean));
  return node;
}

function iconFor(info) {
  const box = el('div', { class: 'ext-icon' });
  const glyph = () => { box.innerHTML = GLYPH; }; // constant markup, no third-party data
  const url = largestIcon(info.icons);
  if (!url) { glyph(); return box; }
  const img = el('img', { alt: '', width: 40, height: 40, decoding: 'async' });
  img.addEventListener('error', glyph, { once: true });
  img.src = url;
  box.append(img);
  return box;
}

function renderExtension(a) {
  const { info } = a;
  const enabled = info.enabled !== false;
  const locked = info.mayDisable === false;
  const name = String(a.name);

  const top = el('div', { class: 'ext-top' },
    el('h3', { class: 'ext-name', text: name }),
    info.version ? el('span', { class: 'ext-version', text: `Version ${info.version}` }) : null,
    el('span', { class: 'pills' },
      el('span', { class: 'pill level', text: LEVEL_LABEL[a.level] }),
      el('span', { class: `pill ${enabled ? 'on' : 'off'}`, text: enabled ? 'On' : 'Off' })));

  const body = el('div', { class: 'ext-body' });
  if (a.reasons.length) {
    body.append(el('ul', { class: 'reasons' }, ...a.reasons.map((r) => el('li', { class: r.points ? '' : 'note' },
      el('strong', { text: r.label }), el('span', { text: r.detail })))));
  } else {
    body.append(el('p', { class: 'no-reasons', text: "It doesn't ask for any access to your sites or personal data." }));
  }

  const toggle = el('button', { type: 'button', text: enabled ? 'Disable' : 'Enable', disabled: locked });
  toggle.setAttribute('aria-label', `${enabled ? 'Disable' : 'Enable'} ${name}`);
  toggle.addEventListener('click', () => act(toggle, async () => {
    await api.setEnabled(info.id, !enabled);
    announce(`${name} is now ${enabled ? 'off' : 'on'}.`);
  }));

  const remove = el('button', { type: 'button', class: 'remove', text: 'Remove', disabled: locked });
  remove.setAttribute('aria-label', `Remove ${name}`);
  remove.addEventListener('click', () => {
    if (!isExtension && !armDemo(remove, name)) return;
    act(remove, async () => {
      try {
        await api.uninstall(info.id); // the browser asks the user to confirm
        announce(`${name} was removed.`);
      } catch {
        announce(`${name} was not removed.`); // user cancelled the browser's dialog
      }
    });
  });

  const details = el('button', { type: 'button', text: 'Details' });
  details.setAttribute('aria-label', `Show ${name} in the browser's extension settings`);
  details.addEventListener('click', () => openDetails(info.id, name));

  body.append(el('div', { class: 'actions' }, toggle, remove, details));

  return el('li', { class: `ext${enabled ? '' : ' off'}`, 'data-level': a.level }, iconFor(info), top, body);
}

// Demo mode stands in for the browser's own confirmation dialog: first click arms, second removes.
function armDemo(button, name) {
  if (button.dataset.armed) return true;
  button.dataset.armed = '1';
  button.textContent = `Click again to remove ${name}`;
  setTimeout(() => { delete button.dataset.armed; button.textContent = 'Remove'; }, 4000);
  return false;
}

async function act(button, fn) {
  button.disabled = true;
  try { await fn(); } catch (e) { announce(`That didn't work: ${e?.message || e}`); }
  button.disabled = false;
  await load();
}

async function openDetails(id, name) {
  const url = detailsUrl(id, { firefox: isFirefox });
  if (!isExtension) { announce(`In the extension, this opens ${url} so you can see ${name}'s full settings.`, 6000); return; }
  try {
    await chrome.tabs.create({ url });
  } catch {
    // Firefox doesn't let extensions open about:addons.
    announce(isFirefox
      ? 'Type about:addons in the address bar to see all your add-ons.'
      : 'Open your browser menu, then Extensions, to see this extension.', 8000);
  }
}

function renderList(audited) {
  const counts = summarize(audited);
  $('empty').hidden = counts.total > 0;
  $('summary').hidden = counts.total === 0;
  $('footer').hidden = false;

  const parts = [];
  if (counts.high) parts.push(`${counts.high} can see a lot`);
  if (counts.medium) parts.push(`${counts.medium} have some access`);
  if (counts.low) parts.push(`${counts.low} have little access`);
  $('summary-text').textContent = counts.total
    ? `You have ${counts.total} extension${counts.total === 1 ? '' : 's'}: ${parts.join(', ')}.`
    : '';
  $('summary-chips').replaceChildren(...['high', 'medium', 'low'].filter((l) => counts[l]).map((l) =>
    el('li', { class: 'chip', 'data-level': l }, el('a', { href: `#group-${l}`, text: `${counts[l]} ${GROUPS[l].title.toLowerCase()}` }))));

  $('groups').replaceChildren(...['high', 'medium', 'low'].map((level) => {
    const items = audited.filter((a) => a.level === level);
    if (!items.length) return null;
    return el('section', { class: 'group', id: `group-${level}`, 'data-level': level, 'aria-labelledby': `group-${level}-title` },
      el('div', { class: 'group-head' },
        el('h2', { id: `group-${level}-title`, text: `${GROUPS[level].title} (${items.length})` }),
        el('p', { text: GROUPS[level].text })),
      el('ul', { class: 'ext-list' }, ...items.map(renderExtension)));
  }).filter(Boolean));
}

function showGrant(show) {
  $('grant').hidden = !show;
  if (show) {
    $('summary').hidden = true; $('empty').hidden = true; $('footer').hidden = true;
    $('groups').replaceChildren();
  }
}

let loading = null;
async function load() {
  if (loading) return loading;
  loading = (async () => {
    if (!(await api.hasAccess())) { showGrant(true); return; }
    if (isExtension && !chrome.management?.getAll) { location.reload(); return; } // API appears on reload
    showGrant(false);
    const list = await api.getAll();
    renderList(auditExtensions(list, { selfId: api.selfId }));
  })().catch((e) => announce(`Couldn't load your extensions: ${e?.message || e}`, 0)).finally(() => { loading = null; });
  return loading;
}

// ---- Permission buttons --------------------------------------------------------------
$('grant-btn').addEventListener('click', async () => {
  $('grant-error').hidden = true;
  if (!isExtension) { history.replaceState(null, '', location.pathname); load(); return; }
  try {
    // Must be called directly from the click, before any other await.
    const granted = await chrome.permissions.request(PERM);
    if (!granted) {
      $('grant-error').textContent = "Access wasn't granted, so the list can't be shown. You can try again whenever you like.";
      $('grant-error').hidden = false;
      return;
    }
    announce('Thanks. Checking your extensions…');
    load();
  } catch (e) {
    $('grant-error').textContent = `Your browser didn't allow the request: ${e?.message || e}`;
    $('grant-error').hidden = false;
  }
});

$('revoke').addEventListener('click', async () => {
  if (isExtension) {
    const removed = await chrome.permissions.remove(PERM).catch(() => false);
    if (!removed) { announce("Couldn't remove access. You can remove it from the browser's extension settings."); return; }
  } else {
    history.replaceState(null, '', '?state=grant');
  }
  announce('Done. Site Health Check can no longer see your extensions.');
  load();
});

// ---- Live updates -----------------------------------------------------------------------
if (isExtension) {
  const refresh = () => load();
  chrome.permissions.onAdded?.addListener(refresh);
  chrome.permissions.onRemoved?.addListener(refresh);
  const attachManagement = () => {
    if (!chrome.management?.onInstalled || attachManagement.done) return;
    attachManagement.done = true;
    for (const ev of ['onInstalled', 'onUninstalled', 'onEnabled', 'onDisabled']) chrome.management[ev]?.addListener(refresh);
  };
  attachManagement();
  chrome.permissions.onAdded?.addListener(attachManagement);
} else {
  $('preview-note').hidden = false;
}

load();

// ---- Demo data (preview outside the extension) ----------------------------------------------
function makeDemo() {
  const STORE = 'https://clients2.google.com/service/update2/crx';
  const icon = (letter, bg) => [{ size: 128, url: `data:image/svg+xml,${encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="9" fill="${bg}"/><text x="20" y="27" font-family="Arial,sans-serif" font-size="20" font-weight="700" fill="#fff" text-anchor="middle">${letter}</text></svg>`)}` }];
  const base = { type: 'extension', enabled: true, mayDisable: true, installType: 'normal', updateUrl: STORE, hostPermissions: [] };
  return {
    list: [
      { ...base, id: 'kmhgjfpbcoeddaljkfbbnlbiahkahmkn', name: 'Super Coupon Saver', version: '3.2.1', installType: 'sideload',
        updateUrl: 'https://cdn.coupon-saver-deals.top/update.xml', permissions: ['cookies', 'webRequest', 'management', 'storage', 'tabs'],
        hostPermissions: ['*://*/*'], icons: icon('%', '#e11d48') },
      { ...base, id: 'aeblfdkhhhdcdjpifhhbdiojplfjncoa', name: '1Password – Password Manager', version: '8.11.16.4',
        permissions: ['contextMenus', 'nativeMessaging', 'storage', 'tabs', 'idle', 'scripting', 'webNavigation', 'privacy', 'clipboardWrite'],
        hostPermissions: ['<all_urls>'], icons: icon('1', '#1a62d6') },
      { ...base, id: 'bihmplhobchoageeokmgbdihknkjbknd', name: 'Quick VPN – Free Proxy', version: '5.0.3', enabled: false,
        permissions: ['proxy', 'storage', 'webRequest', 'webRequestAuthProvider'], hostPermissions: ['<all_urls>'] },
      { ...base, id: 'ddkjiahejlhfcafbddmgiahcphecmpfh', name: 'uBlock Origin Lite', version: '2025.1110.1551',
        permissions: ['activeTab', 'declarativeNetRequest', 'scripting', 'storage'], hostPermissions: ['<all_urls>'], icons: icon('u', '#7f1d1d') },
      { ...base, id: 'fmkadmapgofadopljbjfkapdkoienihi', name: 'React Developer Tools', version: '6.1.5',
        permissions: ['storage', 'scripting', 'tabs'], hostPermissions: ['<all_urls>'], icons: icon('R', '#0e7490') },
      { ...base, id: 'ghbmnnjooekpmoecnnnilnnbdlolhkhi', name: 'Google Docs Offline', version: '1.95.1', installType: 'admin', mayDisable: false,
        permissions: ['alarms', 'storage', 'unlimitedStorage'], hostPermissions: ['https://docs.google.com/*', 'https://drive.google.com/*'], icons: icon('D', '#1e8e3e') },
      { ...base, id: 'laookkfknpbbblfpciffpaejjkokdgca', name: 'Momentum', version: '2.31.6',
        permissions: ['storage', 'unlimitedStorage', 'alarms'], icons: icon('M', '#6d28d9') },
      { ...base, id: 'iiihdbnfgjgdojjjbgefnjfkkcimjepi', name: 'Midnight Theme', version: '1.0', type: 'theme', permissions: [] },
    ],
  };
}
