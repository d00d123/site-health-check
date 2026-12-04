// Renders settings toggles from SETTINGS_META, grouped by `group` in the order
// groups first appear. Shared by the popup and the welcome page.
import { SETTINGS_META, PRESETS, presetOf } from '../lib/settings.js';

/** @returns {Array<[string, Array<object>]>} [group, items] in display order */
function groupSettings(meta = SETTINGS_META) {
  const groups = new Map();
  for (const item of meta) {
    if (!groups.has(item.group)) groups.set(item.group, []);
    groups.get(item.group).push(item);
  }
  return [...groups];
}

/**
 * @param {HTMLElement} container  emptied and filled with one <fieldset> per group
 * @param {object} values          current settings ({ key: boolean })
 * @param {(key: string, checked: boolean) => void} onChange
 * @param {{ idPrefix?: string, keys?: string[] }} [opts]  `keys` limits which settings are shown
 */
export function renderSettingsForm(container, values, onChange, { idPrefix = 'setting', keys } = {}) {
  const meta = keys ? SETTINGS_META.filter((m) => keys.includes(m.key)) : SETTINGS_META;
  container.replaceChildren();
  for (const [group, items] of groupSettings(meta)) {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'setting-group';
    const legend = document.createElement('legend');
    legend.textContent = group;
    fieldset.append(legend);
    for (const { key, label } of items) {
      const row = document.createElement('label');
      row.className = 'toggle';
      const input = document.createElement('input');
      input.type = 'checkbox';
      input.id = `${idPrefix}-${key}`;
      input.dataset.setting = key;
      input.checked = !!values[key];
      input.addEventListener('change', () => onChange(key, input.checked));
      const text = document.createElement('span');
      text.textContent = label;
      row.append(input, text);
      fieldset.append(row);
    }
    container.append(fieldset);
  }
}

/**
 * Renders Relaxed / Balanced / Strict preset cards (radio group).
 * @param {HTMLElement} container
 * @param {object} values           current settings
 * @param {(name: string, values: object) => void} onPick  called with the preset's values
 * @returns {(values: object) => void}  call after settings change to refresh the selection
 */
export function renderPresetPicker(container, values, onPick, { idPrefix = 'preset' } = {}) {
  container.replaceChildren();
  const group = document.createElement('div');
  group.className = 'presets';
  group.setAttribute('role', 'radiogroup');
  group.setAttribute('aria-label', 'Protection level');
  const inputs = [];
  for (const [name, preset] of Object.entries(PRESETS)) {
    const label = document.createElement('label');
    label.className = 'preset';
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = `${idPrefix}-level`;
    input.value = name;
    input.id = `${idPrefix}-${name}`;
    input.addEventListener('change', () => { if (input.checked) onPick(name, { ...preset.values }); });
    const title = document.createElement('span');
    title.className = 'preset-title';
    title.textContent = preset.label + (name === 'balanced' ? ' (recommended)' : '');
    const desc = document.createElement('span');
    desc.className = 'preset-desc';
    desc.textContent = preset.description;
    label.append(input, title, desc);
    group.append(label);
    inputs.push(input);
  }
  const custom = document.createElement('p');
  custom.className = 'preset-custom';
  custom.textContent = 'Custom: you\'ve changed individual settings below.';
  container.append(group, custom);
  const refresh = (v) => {
    const current = presetOf(v);
    for (const input of inputs) input.checked = input.value === current;
    custom.hidden = current !== 'custom';
  };
  refresh(values);
  return refresh;
}
