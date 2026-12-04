// Full settings page (manifest options_ui). Outside the extension it renders in
// preview mode with defaults and doesn't save.
import { DEFAULT_SETTINGS, TRUSTED_KEY, PAUSED_KEY, HISTORY_PREFIX } from '../lib/settings.js';
import { renderSettingsForm, renderPresetPicker } from '../welcome/settings-form.js';

const $ = (id) => document.getElementById(id);
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;

let savedTimer = null;
function announce(text) {
  clearTimeout(savedTimer);
  $('saved').textContent = text;
  savedTimer = setTimeout(() => { $('saved').textContent = ''; }, 2500);
}

// One list renderer for Trusted sites and Paused sites.
async function renderSiteList({ key, id, removeLabel, removed }) {
  const list = isExtension ? (await chrome.storage.local.get({ [key]: [] }))[key] : [];
  $(`${id}-list`).replaceChildren(...list.map((domain) => {
    const li = document.createElement('li');
    const name = document.createElement('span');
    name.className = 'mono';
    name.textContent = domain; // textContent: domains come from visited URLs
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'link';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', `${removeLabel} ${domain}`);
    remove.addEventListener('click', async () => {
      const current = (await chrome.storage.local.get({ [key]: [] }))[key];
      await chrome.storage.local.set({ [key]: current.filter((d) => d !== domain) });
      announce(`${domain} ${removed}.`);
      renderSiteList({ key, id, removeLabel, removed });
    });
    li.append(name, remove);
    return li;
  }));
  $(`${id}-empty`).hidden = list.length > 0;
}
const renderTrusted = () => renderSiteList({ key: TRUSTED_KEY, id: 'trusted', removeLabel: 'Stop trusting', removed: 'is no longer trusted' });
const renderPaused = () => renderSiteList({ key: PAUSED_KEY, id: 'paused', removeLabel: 'Resume on', removed: 'is no longer paused' });

async function renderHistoryCount() {
  if (!isExtension) return;
  const keys = Object.keys(await chrome.storage.local.get(null)).filter((k) => k.startsWith(HISTORY_PREFIX));
  $('history-count').textContent = keys.length
    ? `Site history for ${keys.length} site(s) is stored only in this browser.`
    : 'No site history stored yet.';
  $('clear-history').disabled = keys.length === 0;
}

async function init() {
  $('preview-note').hidden = isExtension;
  const values = isExtension
    ? { ...DEFAULT_SETTINGS, ...(await chrome.storage.local.get(DEFAULT_SETTINGS)) }
    : { ...DEFAULT_SETTINGS };

  const save = async (changes, message) => {
    Object.assign(values, changes);
    refreshPreset(values);
    if (!isExtension) return announce('Preview mode: not saved.');
    await chrome.storage.local.set(changes);
    announce(message);
  };
  const renderForm = () => renderSettingsForm($('settings-form'), values, (key, checked) => save({ [key]: checked }, 'Saved.'), { idPrefix: 'opt' });
  const refreshPreset = renderPresetPicker($('presets'), values, (name, presetValues) => {
    save(presetValues, `Switched to ${name}.`);
    renderForm();
  }, { idPrefix: 'opt' });
  renderForm();
  await Promise.all([renderTrusted(), renderPaused(), renderHistoryCount(), renderSiteDataPermission()]);
}

// ---- Optional permission for clearing stored site data ----------------------------
let siteDataGranted = false; // last known state, so the click handler can call request() without awaiting first

async function renderSiteDataPermission() {
  const status = $('sitedata-status');
  const btn = $('sitedata-toggle');
  if (!isExtension || !chrome.permissions) {
    status.textContent = 'Preview mode';
    btn.disabled = true;
    return;
  }
  const granted = await chrome.permissions.contains({ permissions: ['browsingData'] }).catch(() => false);
  siteDataGranted = granted;
  status.textContent = granted ? 'On: stored data can be cleared' : 'Off: only cookies can be cleared';
  status.dataset.on = String(granted);
  btn.textContent = granted ? 'Remove permission' : 'Allow clearing stored data';
  btn.disabled = false;
}

$('sitedata-toggle').addEventListener('click', async () => {
  // request() must be the first async call in the click handler, or the browser
  // treats it as outside the click and refuses to show its prompt.
  try {
    if (siteDataGranted) {
      await chrome.permissions.remove({ permissions: ['browsingData'] });
      announce('Stored-data clearing turned off.');
    } else {
      const ok = await chrome.permissions.request({ permissions: ['browsingData'] });
      announce(ok ? 'Stored-data clearing turned on.' : 'Permission not granted; only cookies will be cleared.');
    }
  } catch (e) {
    announce(`Couldn't change the permission: ${e?.message || e}`);
  }
  renderSiteDataPermission();
});

$('clear-history').addEventListener('click', async () => {
  if (!isExtension) return announce('Preview mode: nothing to clear.');
  const keys = Object.keys(await chrome.storage.local.get(null)).filter((k) => k.startsWith(HISTORY_PREFIX));
  await chrome.storage.local.remove(keys);
  announce(`Cleared history for ${keys.length} site(s).`);
  renderHistoryCount();
});

init().catch((e) => { $('saved').textContent = `Couldn't load settings: ${e?.message || e}`; });
