// Self-service Security Toolkit. Works the same inside the extension and as a
// plain web page (it uses no extension APIs), so it can also be hosted as a demo.
import { detectInput, buildLookups, SELF_SERVICE_TOOLS } from '../lib/lookups.js';
import { analyzeUrl, isShortener } from '../lib/link-analysis.js';
import { assessDownload } from '../lib/download-risk.js';
import { unwrapUrl } from '../lib/unwrap.js';

const $ = (id) => document.getElementById(id);
const MAX_FILE_BYTES = 500 * 1024 * 1024;
const VERDICT_TEXT = {
  safe: ['safe', 'No warning signs in the address itself.'],
  caution: ['caution', 'Some warning signs. Check it with the services below before trusting it.'],
  danger: ['danger', 'Strong warning signs. Treat this as dangerous.'],
};

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text; // inputs and file names are untrusted
  return n;
}

function serviceLink(l) {
  const a = el('a', 'service');
  a.href = l.url;
  a.target = '_blank';
  a.rel = 'noopener noreferrer'; // don't leak this page, and isolate the new tab
  a.append(el('span', 'service-name', `${l.name} ↗`), el('span', 'service-desc', l.description));
  const shares = el('span', 'service-shares');
  shares.textContent = l.shares ? `Shares ${l.shares} with ${l.sharesWith}` : `Opens ${l.sharesWith}`;
  a.append(shares);
  if (l.note) a.append(el('span', 'service-note', l.note));
  return a;
}

function renderGroups(container, groups) {
  container.replaceChildren(...groups.map((g) => {
    const section = el('div', 'group');
    section.append(el('h3', null, g.title), el('p', 'group-desc', g.description));
    const grid = el('div', 'services');
    grid.append(...g.links.map(serviceLink));
    section.append(grid);
    return section;
  }));
}

// ---- Investigate ---------------------------------------------------------------
function renderVerdict(detected) {
  const box = $('verdict');
  box.hidden = true;
  if (detected.type !== 'url' && detected.type !== 'domain') return;
  let analysis;
  try { analysis = analyzeUrl(detected.type === 'url' ? detected.value : `https://${detected.value}/`); } catch { return; }
  const [cls, text] = VERDICT_TEXT[analysis.verdict] ?? VERDICT_TEXT.caution;
  box.className = `verdict ${cls}`;
  box.replaceChildren(el('strong', null, 'Quick check: '), text);
  const problems = (analysis.checks ?? []).filter((c) => c.status === 'fail' || c.status === 'warn').slice(0, 4);
  if (problems.length) {
    const ul = el('ul');
    for (const c of problems) ul.append(el('li', null, `${c.label}: ${c.detail}`));
    box.append(ul);
  }
  box.hidden = false;
}

const short = (s, max = 140) => (s.length > max ? `${s.slice(0, max - 40)}…${s.slice(-39)}` : s);

/** Show what a wrapped/redirect link really points to. Returns the destination to analyze. */
function renderUnwrapped(detected) {
  const box = $('unwrapped');
  box.hidden = true;
  box.replaceChildren();
  if (detected.type !== 'url') return detected;
  const u = unwrapUrl(detected.value);

  if (u.hiddenScheme) {
    box.className = 'unwrapped danger';
    box.append(el('strong', null, 'Hidden script link: '), `this wraps a ${u.hiddenScheme} link instead of a web page. Don't open it.`);
    box.hidden = false;
    return detected;
  }
  if (!u.changed) {
    if (u.opaque) {
      box.className = 'unwrapped note';
      box.append(el('strong', null, `${u.opaque} link: `), "the real destination is stored on that company's server, so it can't be revealed offline. Check the sender before clicking.");
      box.hidden = false;
    }
    return detected;
  }

  box.className = 'unwrapped';
  const wrappers = [...new Set(u.steps.map((s) => s.via))];
  box.append(el('div', 'uw-title', `Unwrapped: ${wrappers.join(' → ')}`));
  box.append(el('div', 'uw-label', 'This link really goes to'));
  box.append(el('div', 'uw-final mono', short(u.final, 300)));

  const chain = el('ol', 'uw-chain');
  for (const step of u.steps) {
    const li = el('li');
    let host = '';
    try { host = new URL(step.from).hostname; } catch { /* ignore */ }
    li.append(el('span', 'uw-via', step.via), ' ', el('span', 'mono muted', host));
    chain.append(li);
  }
  box.append(chain);

  const copy = el('button', 'link', 'Copy the real link');
  copy.type = 'button';
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(u.final); copy.textContent = 'Copied ✓'; } catch { copy.textContent = 'Copy failed'; }
  });
  box.append(copy, el('p', 'hint', 'The checks and lookups below use the real destination.'));
  box.hidden = false;
  return detectInput(u.final);
}

const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;

/** Shortened links hide their destination; inside the extension, offer to ask the shortener. */
function renderReveal(detected) {
  const box = $('reveal');
  box.replaceChildren();
  box.hidden = !(detected.type === 'url' && isShortener(detected.domain ?? ''));
  if (box.hidden) return;
  box.append(el('strong', null, 'Shortened link: '), `${detected.domain} hides where this goes. `);
  if (!isExtension) {
    box.append('Revealing it works inside the extension.');
    return;
  }
  const btn = el('button', 'link', 'Reveal destination');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    btn.textContent = 'Asking the shortener…';
    const res = await chrome.runtime.sendMessage({ type: 'expandLink', url: detected.value }).catch(() => null);
    if (res?.finalUrl && res.finalUrl !== detected.value) {
      $('q').value = res.finalUrl;
      lookup(res.finalUrl);
    } else {
      btn.replaceWith(res?.error || "Couldn't reveal where this link goes.");
    }
  });
  box.append(btn, el('span', 'muted', ' (sends one request to the shortener, without cookies)'));
}

function lookup(raw, { updateUrl = true } = {}) {
  const detected = renderUnwrapped(detectInput(raw));
  renderReveal(detected);
  $('detected').hidden = !raw.trim();
  $('detected-type').textContent = detected.label;
  $('detected-type').dataset.type = detected.type ?? 'none';
  $('detected-value').textContent = detected.type ? detected.value : '';
  $('full-url-row').hidden = detected.type !== 'url';
  renderVerdict(detected);

  if (!detected.type) {
    $('results').replaceChildren(el('p', 'empty', 'Paste a link (https://…), domain (example.com), IP address, file hash (MD5, SHA-1 or SHA-256) or email address.'));
  } else {
    renderGroups($('results'), buildLookups(detected, { shareFullUrl: $('share-full').checked }));
  }
  if (updateUrl) {
    const url = new URL(location.href);
    if (raw.trim()) url.searchParams.set('q', raw.trim()); else url.searchParams.delete('q');
    history.replaceState(null, '', url);
  }
}

$('lookup-form').addEventListener('submit', (e) => { e.preventDefault(); lookup($('q').value); });
$('q').addEventListener('input', () => lookup($('q').value, { updateUrl: false }));
$('share-full').addEventListener('change', () => lookup($('q').value, { updateUrl: false }));

// ---- File fingerprinting ---------------------------------------------------------
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const formatSize = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

async function checkFile(file) {
  const out = $('file-result');
  out.hidden = false;
  out.replaceChildren(el('p', 'muted', `Working out the fingerprint of ${file.name}…`));
  if (file.size > MAX_FILE_BYTES) {
    out.replaceChildren(el('p', 'error', `This file is ${formatSize(file.size)}. The limit is 500 MB; use the upload option below instead.`));
    return;
  }
  const buf = await file.arrayBuffer();
  const [sha256, sha1] = await Promise.all([crypto.subtle.digest('SHA-256', buf), crypto.subtle.digest('SHA-1', buf)]);
  const hash = hex(sha256);

  out.replaceChildren();
  const meta = el('dl', 'file-meta');
  const row = (k, v, mono) => { meta.append(el('dt', null, k), el('dd', mono ? 'mono' : null, v)); };
  row('File', file.name);
  row('Size', formatSize(file.size));
  row('SHA-256', hash, true);
  row('SHA-1', hex(sha1), true);
  out.append(meta);

  // Local name-based warnings (double extensions, hidden right-to-left tricks, programs, macros).
  const risk = assessDownload({ filename: file.name, mime: file.type });
  if (risk.reasons.length) {
    const warn = el('div', `verdict ${risk.level === 'high' ? 'danger' : 'caution'}`);
    warn.append(el('strong', null, risk.level === 'high' ? 'Warning: ' : 'Be careful: '));
    warn.append(risk.reasons.map((r) => r.label).join(' · '));
    out.append(warn);
  }

  const copy = el('button', 'link', 'Copy SHA-256');
  copy.type = 'button';
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(hash); copy.textContent = 'Copied ✓'; } catch { copy.textContent = 'Copy failed'; }
  });
  out.append(copy);

  const groups = buildLookups(detectInput(hash));
  const holder = el('div', 'results');
  renderGroups(holder, groups);
  out.append(holder, el('p', 'hint', 'No results? That only means nobody has reported this exact file. It doesn\'t prove it\'s safe.'));
}

function handleFile(f) {
  if (!f) return;
  checkFile(f).catch((err) => {
    $('file-result').hidden = false;
    $('file-result').replaceChildren(el('p', 'error', `Couldn't read that file${err?.message ? ` (${err.message})` : ''}. Folders can't be checked; choose a single file.`));
  });
}
$('file').addEventListener('change', (e) => handleFile(e.target.files?.[0]));
const drop = $('drop');
for (const evt of ['dragenter', 'dragover']) drop.addEventListener(evt, (e) => { e.preventDefault(); drop.classList.add('over'); });
for (const evt of ['dragleave', 'drop']) drop.addEventListener(evt, () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => { e.preventDefault(); handleFile(e.dataTransfer?.files?.[0]); });
drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('file').click(); } });

// ---- Other tools -----------------------------------------------------------------
$('tools').replaceChildren(...SELF_SERVICE_TOOLS.map((t) => {
  const li = el('li');
  const a = el('a', 'service');
  a.href = t.url;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.append(el('span', 'service-name', `${t.name} ↗`), el('span', 'service-desc', t.description));
  li.append(a);
  return li;
}));

// Prefill from ?q= (popup, link check, right-click menu).
const initial = new URLSearchParams(location.search).get('q') ?? '';
$('q').value = initial;
lookup(initial, { updateUrl: false });
if (!initial) $('q').focus();
