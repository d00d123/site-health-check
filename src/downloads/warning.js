// Download warning window, opened by src/features/downloads.js with ?id=<download id>.
// The risk is re-assessed here from the real download item: the query string
// only carries the id, so a crafted link can't make up its own reasons.
// Outside the extension it renders a preview from ?filename=&url=&referrer=&mime=.
import { assessDownload } from '../lib/download-risk.js';
import { renderInvestigate } from '../toolkit/investigate.js';
import { toUnicodeHost } from '../lib/domain.js';
import { TRUSTED_KEY } from '../lib/settings.js';

const $ = (id) => document.getElementById(id);
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id && !!chrome.downloads;
const params = new URLSearchParams(location.search);
const rawId = params.get('id') ?? '';
const id = /^\d{1,15}$/.test(rawId) ? Number(rawId) : null;

let item = null;
let trusted = [];
let busy = false;

function previewItem() {
  return {
    id: 0,
    filename: params.get('filename') ?? 'invoice.pdf.exe',
    url: params.get('url') ?? 'https://paypa1.com/billing/invoice.pdf.exe',
    referrer: params.get('referrer') ?? 'https://paypa1.com/billing',
    mime: params.get('mime') ?? 'application/x-msdownload',
    state: params.get('state') ?? 'in_progress',
    paused: params.get('state') ? params.get('state') === 'in_progress' : true,
  };
}

function hostLabel(host) {
  if (!host) return null;
  const shown = toUnicodeHost(host);
  return shown === host ? host : `${shown}  (${host})`;
}

function setButtons({ cancel, keep, cancelText, keepText }) {
  $('cancel').hidden = !cancel;
  $('keep').hidden = !keep;
  if (cancelText) $('cancel').textContent = cancelText;
  if (keepText) $('keep').textContent = keepText;
  $('cancel').disabled = busy;
  $('keep').disabled = busy;
}

function renderMissing(message) {
  item = null;
  document.body.className = 'medium';
  $('eyebrow').textContent = 'Site Health Check';
  $('title').textContent = 'Download not found';
  $('status').textContent = message;
  $('filename').textContent = '—';
  $('sources').replaceChildren();
  $('reasons').replaceChildren();
  $('hint').hidden = true;
  setButtons({ cancel: false, keep: true, keepText: 'Close' });
}

function render() {
  const risk = assessDownload({
    filename: item.filename, url: item.url, finalUrl: item.finalUrl,
    referrer: item.referrer, mime: item.mime, trusted,
  });
  document.body.className = risk.level === 'high' ? 'high' : 'medium';
  const done = item.state === 'complete';
  const gone = item.state === 'interrupted' || item.exists === false;
  const pausedNow = item.state === 'in_progress' && item.paused;
  const titleStart = pausedNow ? 'Download paused' : 'Risky download';
  document.title = risk.displayName ? `${titleStart}: ${risk.displayName}` : titleStart;

  $('eyebrow').textContent = pausedNow ? 'Site Health Check paused a download' : 'Site Health Check checked a download';
  $('title').textContent = risk.level === 'high'
    ? 'This download could harm your computer'
    : risk.level === 'medium' ? 'Check this download before you open it' : 'This download looks OK';

  $('status').textContent = gone ? 'This download was cancelled or the file was removed. There is nothing left to do.'
    : done ? 'The file finished downloading before it could be paused. It has not been opened.'
      : pausedNow ? 'It is paused, so nothing has been saved or opened yet.'
        : 'It is still downloading. It could not be paused.';

  // textContent only: file names and hosts are chosen by whoever serves the file.
  $('filename').textContent = risk.displayName || 'Name not decided yet';

  const rows = [['From', hostLabel(risk.sourceHost) ?? (item.url?.startsWith('data:') ? 'Created by the page' : null)],
    ['Linked from', risk.referrerHost !== risk.sourceHost ? hostLabel(risk.referrerHost) : null]];
  $('sources').replaceChildren(...rows.filter(([, v]) => v).flatMap(([k, v]) => {
    const dt = document.createElement('dt');
    dt.textContent = k;
    const dd = document.createElement('dd');
    dd.textContent = v;
    return [dt, dd];
  }));

  $('reasons').replaceChildren(...risk.reasons.map((r) => {
    const li = document.createElement('li');
    li.className = r.severity;
    const strong = document.createElement('strong');
    strong.textContent = r.label;
    const span = document.createElement('span');
    span.textContent = r.detail;
    li.append(strong, span);
    return li;
  }));

  renderInvestigate($('investigate'), risk.sourceHost ?? risk.referrerHost ?? '');
  $('check-file').hidden = !done;
  $('hint').hidden = gone;
  if (gone) setButtons({ cancel: false, keep: true, keepText: 'Close' });
  else if (done) setButtons({ cancel: true, keep: true, cancelText: 'Delete file', keepText: 'Keep file' });
  else setButtons({ cancel: true, keep: true, cancelText: 'Cancel and delete', keepText: 'Keep download' });
}

async function load() {
  if (!isExtension) {
    $('preview').hidden = false;
    item = previewItem();
    render();
    return;
  }
  if (id == null) return renderMissing('This window was opened without a valid download.');
  const [[found], stored] = await Promise.all([
    chrome.downloads.search({ id }).catch(() => []),
    chrome.storage.local.get({ [TRUSTED_KEY]: [] }).catch(() => ({})),
  ]);
  trusted = Array.isArray(stored[TRUSTED_KEY]) ? stored[TRUSTED_KEY] : [];
  if (!found) return renderMissing('This download no longer exists. It may have been cancelled or cleared from your downloads list.');
  item = found;
  render();
}

function closeSoon(message) {
  $('result').textContent = message;
  setTimeout(() => window.close(), 900);
}

async function act(fn) {
  if (busy) return;
  if (!isExtension) { $('result').textContent = 'Preview only: nothing happens outside the extension.'; return; }
  busy = true;
  $('cancel').disabled = true;
  $('keep').disabled = true;
  try {
    await fn();
  } catch (e) {
    $('result').textContent = `Something went wrong: ${e?.message || e}. You can manage this download from your browser's Downloads page.`;
    busy = false;
    await load();
  }
}

$('keep').addEventListener('click', () => act(async () => {
  if (!item) return window.close();
  const [cur] = await chrome.downloads.search({ id: item.id });
  if (cur?.state === 'in_progress' && cur.paused) {
    await chrome.downloads.resume(item.id);
    closeSoon('Download resumed.');
  } else {
    window.close();
  }
}));

$('cancel').addEventListener('click', () => act(async () => {
  if (!item) return window.close();
  const [cur] = await chrome.downloads.search({ id: item.id });
  if (!cur) return closeSoon('This download is already gone.');
  if (cur.state === 'in_progress') {
    await chrome.downloads.cancel(item.id); // also removes the partial file
  } else if (cur.state === 'complete' && cur.exists !== false) {
    await chrome.downloads.removeFile(item.id);
  }
  await chrome.downloads.erase({ id: item.id }).catch(() => {});
  closeSoon(cur.state === 'complete' ? 'File deleted.' : 'Download cancelled and deleted.');
}));

if (isExtension) {
  // Keep the page in sync if the name is decided later or the user acts in the Downloads page.
  chrome.downloads.onChanged.addListener((delta) => {
    if (delta.id === id && !busy) load();
  });
  chrome.downloads.onErased.addListener((erasedId) => {
    if (erasedId === id && !busy) renderMissing('This download was removed from your downloads list.');
  });
}

load().then(() => { if (!$('cancel').hidden) $('cancel').focus(); else $('keep').focus(); });
