// The extension's full-page warning, in two kinds:
//  - block (?url=…): opening an impersonation site (block mode, src/background.js)
//  - redirect (?kind=redirect&from=…&to=…[&repeat=1]): a page tried to send the
//    tab to another site without a click (src/features/redirects.js)
// Addresses come from the query string, so only http(s) is ever navigated to,
// and they are shown with textContent only.
import { analyzeDomain, findLookalike, registrableDomain, toUnicodeHost } from '../lib/domain.js';
import { TRUSTED_KEY } from '../lib/settings.js';
import { toolkitPath } from '../lib/lookups.js';

const $ = (id) => document.getElementById(id);
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;
const params = new URLSearchParams(location.search);
const kind = params.get('kind') === 'redirect' ? 'redirect' : 'block';
document.body.dataset.kind = kind;

const parse = (s) => { try { const u = new URL(s ?? ''); return /^https?:$/.test(u.protocol) ? u : null; } catch { return null; } };
const showHost = (u) => { const uni = toUnicodeHost(u.hostname); return uni === u.hostname ? u.hostname : `${uni}  (${u.hostname})`; };
const addReason = (text) => { const li = document.createElement('li'); li.textContent = text; $('reasons').append(li); };

async function closeTab() {
  if (!isExtension) return;
  const tab = await chrome.tabs.getCurrent().catch(() => null);
  if (tab?.id != null) chrome.tabs.remove(tab.id);
}

// The address the warning is about.
const target = parse(kind === 'redirect' ? params.get('to') : params.get('url'));
const match = target ? findLookalike(target.hostname) : null;
if (target) $('investigate').href = `../../${toolkitPath(target.hostname)}`;

if (!target) {
  $('title').textContent = 'Invalid address';
  $('host').textContent = '—';
  $('advanced').hidden = true;
  $('investigate').hidden = true;
} else if (kind === 'block') {
  // ---- Block mode ---------------------------------------------------------------
  document.title = 'Warning: possible impersonation site';
  $('host').textContent = showHost(target);
  if (match) $('title').textContent = `This site may be pretending to be ${match.official}`;
  for (const r of analyzeDomain(target.href).filter((c) => c.status === 'fail')) addReason(r.detail);
  if (match) $('safe').textContent = `Go to the real ${match.official}`;

  $('safe').addEventListener('click', () => (match ? location.replace(`https://${match.official}/`) : closeTab()));
  $('continue').addEventListener('click', async () => {
    if (!isExtension) return;
    const reg = registrableDomain(target.hostname);
    const { [TRUSTED_KEY]: list = [] } = await chrome.storage.local.get(TRUSTED_KEY);
    if (!list.includes(reg)) await chrome.storage.local.set({ [TRUSTED_KEY]: [...list, reg] });
    location.replace(target.href);
  });
} else {
  // ---- Forced redirect ------------------------------------------------------------
  const from = parse(params.get('from'));
  const repeat = params.get('repeat') === '1';
  document.title = 'Redirect stopped';
  $('badge').textContent = '↪';
  $('eyebrow').textContent = 'Site Health Check stopped a redirect';
  $('title').textContent = repeat ? 'This page keeps trying to send you away' : 'This page tried to send you somewhere else';
  $('lead').textContent = `You were reading ${from ? from.hostname : 'a page'}. Without you clicking anything, it tried to take this tab to:`;
  $('host').textContent = target.href.length > 160 ? `${target.href.slice(0, 120)}…` : target.href;
  if (match) addReason(`${target.hostname} is made to look like ${match.official}, but it's a different site.`);
  $('hint').textContent = 'Unexpected redirects are a common way scam ads push people to fake prize pages, virus alerts and phishing sites.';
  $('advanced').hidden = true;
  $('go-on').hidden = false;
  $('to-short').textContent = showHost(target);
  $('safe').textContent = repeat ? 'Close this tab' : 'Go back';

  $('safe').addEventListener('click', async () => {
    if (repeat) return closeTab();
    // Remember the choice: if this page redirects again, the warning offers to close the tab.
    if (isExtension && from) await chrome.runtime.sendMessage({ type: 'redirectStayed', from: from.href }).catch(() => {});
    if (history.length > 1) history.back();
    else if (from) location.replace(from.href);
  });
  $('go-on').addEventListener('click', () => location.replace(target.href));
}

$('safe').focus();
