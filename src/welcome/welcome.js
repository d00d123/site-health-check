// Onboarding page, opened once on install (src/features/welcome.js).
// Outside the extension it renders in preview mode and doesn't save settings.
import { DEFAULT_SETTINGS } from '../lib/settings.js';
import { renderSettingsForm, renderPresetPicker } from './settings-form.js';

const $ = (id) => document.getElementById(id);
const isExtension = typeof chrome !== 'undefined' && !!chrome.runtime?.id;

let savedTimer = null;
function announce(text) {
  clearTimeout(savedTimer);
  $('saved').textContent = text;
  savedTimer = setTimeout(() => { $('saved').textContent = ''; }, 2500);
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
  const renderForm = () => renderSettingsForm($('settings-form'), values, (key, checked) => save({ [key]: checked }, 'Saved.'), { idPrefix: 'welcome' });
  const refreshPreset = renderPresetPicker($('presets'), values, (name, presetValues) => {
    save(presetValues, `Switched to ${name}.`);
    renderForm();
  }, { idPrefix: 'welcome' });
  renderForm();
}

$('done').addEventListener('click', async () => {
  if (isExtension) {
    const tab = await chrome.tabs.getCurrent().catch(() => null);
    if (tab?.id != null) return chrome.tabs.remove(tab.id);
  }
  window.close();
});

init().catch((e) => { $('saved').textContent = `Couldn't load settings: ${e?.message || e}`; });
