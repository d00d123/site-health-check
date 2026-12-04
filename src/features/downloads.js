// Dangerous-download guard: pauses downloads that look risky (programs,
// disguised file names, macro documents, lookalike or unencrypted sources)
// and opens a small window asking the user to keep or delete the file.
// The decision logic lives in src/lib/download-risk.js.
import { assessDownload, shouldPause } from '../lib/download-risk.js';

const WARNED_PREFIX = 'dlwarn:'; // chrome.storage.session: download ids we already warned about
const WINDOW = { width: 460, height: 700 };

export function register(ctx) {
  const warned = new Set(); // in-memory guard against onCreated/onChanged racing each other

  // onCreated usually arrives before the browser has picked the file name, so
  // we assess what we know (URL, MIME, referrer) and check again once the
  // final name is set. We deliberately avoid onDeterminingFilename: having a
  // listener there changes how other extensions' downloads get named.
  chrome.downloads.onCreated.addListener((item) => {
    check(item).catch(() => {});
  });

  chrome.downloads.onChanged.addListener((delta) => {
    if (!delta.filename?.current) return;
    chrome.downloads.search({ id: delta.id })
      .then(([item]) => item && check(item))
      .catch(() => {});
  });

  async function check(item) {
    if (!item || warned.has(item.id)) return;
    if (item.byExtensionId && item.byExtensionId === chrome.runtime.id) return; // our own exports
    if (item.state === 'interrupted' || item.exists === false) return; // already cancelled or failed

    const [settings, trusted] = await Promise.all([ctx.getSettings(), ctx.getTrusted()]);
    if (!settings.downloadGuard) return;

    const risk = assessDownload({
      filename: item.filename, url: item.url, finalUrl: item.finalUrl,
      referrer: item.referrer, mime: item.mime, trusted,
    });
    if (!shouldPause(risk, { strict: settings.downloadStrict }) || warned.has(item.id)) return;
    warned.add(item.id);

    // Survive service-worker restarts: don't warn twice for the same download.
    const key = WARNED_PREFIX + item.id;
    if ((await chrome.storage.session.get(key))[key]) return;
    await chrome.storage.session.set({ [key]: Date.now() });

    // Small files can finish before we get here; pause() then rejects and the
    // warning page offers to delete the finished file instead.
    if (item.state === 'in_progress') await chrome.downloads.pause(item.id).catch(() => {});
    await openWarning(item.id);
  }
}

async function openWarning(id) {
  const url = chrome.runtime.getURL(`src/downloads/warning.html?id=${encodeURIComponent(id)}`);
  const opts = { url, type: 'popup', focused: true, ...WINDOW };
  try {
    const win = await chrome.windows.getLastFocused({ windowTypes: ['normal'] });
    if (win?.type === 'normal' && win.width && win.left != null) {
      opts.left = Math.max(0, Math.round(win.left + (win.width - WINDOW.width) / 2));
      opts.top = Math.max(0, Math.round(win.top + 80));
    }
  } catch { /* no browser window focused; let the browser place it */ }
  try {
    await chrome.windows.create(opts);
  } catch {
    await chrome.tabs.create({ url }).catch(() => {});
  }
}
