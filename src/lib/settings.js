// User settings (chrome.storage.local). Content scripts can't import modules,
// so content scripts keep their own copy of the defaults they need.
export const DEFAULT_SETTINGS = {
  linkInspector: true, // hover tooltip on risky links
  blockMode: true, // full-page warning before lookalike / impersonation sites
  formWatcher: true, // warn when focusing a password field on a risky page
  history: true, // remember grades per site and alert on regressions
  autofillGuard: true, // warn about hidden fields that harvest autofill data
  clipboardGuard: true, // warn when a page changes what you copy
  bitbGuard: true, // detect fake "browser-in-the-browser" login windows
  tabnabGuard: true, // detect background tabs that swap to a different site
  formjackGuard: true, // detect scripts skimming card/password fields
  brandGuard: true, // detect login pages imitating a brand on a domain it doesn't own
  extensionAlerts: true, // notify when a newly installed extension has risky permissions (needs auditor access)
  downloadGuard: true, // pause and warn on high-risk downloads
  downloadStrict: false, // also pause ordinary installers and macro documents
  notifGuard: true, // hold back notification requests until you allow the site
  popupGuard: true, // block cross-site pop-unders opened from clicks on plain content
  redirectGuard: true, // warn when a page sends you to another site without a click
  stripTracking: true, // remove utm_, fbclid, gclid… from page addresses
  notifications: false, // system notification when a saved site gets worse (the badge ↓ shows it anyway)
  domainAge: false, // opt-in: look up domain registration date via RDAP (sends the domain to rdap.org)
};

// Drives the popup's settings panel. Order = display order within each group.
export const SETTINGS_META = [
  { key: 'linkInspector', group: 'Warnings', label: 'Warn me when I hover over risky links' },
  { key: 'formWatcher', group: 'Warnings', label: 'Warn me before I type a password on a risky page' },
  { key: 'autofillGuard', group: 'Warnings', label: 'Warn about hidden form fields that steal autofill data' },
  { key: 'clipboardGuard', group: 'Warnings', label: 'Warn when a page changes what I copy' },
  { key: 'bitbGuard', group: 'Warnings', label: 'Detect fake login pop-up windows' },
  { key: 'tabnabGuard', group: 'Warnings', label: 'Warn when a background tab secretly changes site' },
  { key: 'formjackGuard', group: 'Warnings', label: 'Detect scripts that skim card numbers and passwords' },
  { key: 'brandGuard', group: 'Warnings', label: "Detect login pages pretending to be a brand they don't belong to" },
  { key: 'blockMode', group: 'Protection', label: 'Block sites that impersonate well-known brands' },
  { key: 'downloadGuard', group: 'Protection', label: 'Pause dangerous downloads and ask me first' },
  { key: 'downloadStrict', group: 'Protection', label: 'Also pause every installer and macro document (strict)' },
  { key: 'notifGuard', group: 'Blocking', label: 'Hold back notification requests until I allow the site' },
  { key: 'popupGuard', group: 'Blocking', label: 'Block pop-under ads' },
  { key: 'redirectGuard', group: 'Blocking', label: 'Stop pages from sending me to other sites without a click' },
  { key: 'stripTracking', group: 'Blocking', label: 'Remove tracking codes from links (utm_, fbclid, gclid…)' },
  { key: 'history', group: 'History', label: 'Remember site grades and alert me when they get worse' },
  { key: 'notifications', group: 'History', label: 'Show a notification when a site gets worse' },
  { key: 'extensionAlerts', group: 'Protection', label: 'Alert me when a new extension can read all my sites (open "Check my extensions" once and allow access)' },
  { key: 'domainAge', group: 'Online lookups', label: 'Check how old a domain is (sends the domain name to rdap.org)' },
];

export const TRUSTED_KEY = 'trustedSites'; // registrable domains the user chose to trust
// Sites where you paused Site Health Check: no in-page warnings, blocking or link cleaning.
export const PAUSED_KEY = 'pausedSites';
export const HISTORY_PREFIX = 'history:';

// One-click presets. They only set protection/warning switches; history,
// online lookups and display preferences are left as the user chose.
export const PRESETS = {
  relaxed: {
    label: 'Relaxed',
    description: 'Only interrupt for clear attacks: fake sites, fake log-in windows, clipboard tricks and dangerous files.',
    values: {
      linkInspector: false, formWatcher: true, autofillGuard: false, clipboardGuard: true, bitbGuard: true,
      tabnabGuard: false, formjackGuard: true, brandGuard: true, extensionAlerts: false, notifGuard: true, popupGuard: true, redirectGuard: false, stripTracking: true, blockMode: true, downloadGuard: true, downloadStrict: false, notifications: false,
    },
  },
  balanced: {
    label: 'Balanced',
    description: 'Warns about risky links, forms and downloads without getting in the way.',
    values: {
      linkInspector: true, formWatcher: true, autofillGuard: true, clipboardGuard: true, bitbGuard: true,
      tabnabGuard: true, formjackGuard: true, brandGuard: true, extensionAlerts: true, notifGuard: true, popupGuard: true, redirectGuard: true, stripTracking: true, blockMode: true, downloadGuard: true, downloadStrict: false, notifications: false,
    },
  },
  strict: {
    label: 'Strict',
    description: 'Everything on, and every installer or macro document is paused until you approve it.',
    values: {
      linkInspector: true, formWatcher: true, autofillGuard: true, clipboardGuard: true, bitbGuard: true,
      tabnabGuard: true, formjackGuard: true, brandGuard: true, extensionAlerts: true, notifGuard: true, popupGuard: true, redirectGuard: true, stripTracking: true, blockMode: true, downloadGuard: true, downloadStrict: true, notifications: true,
    },
  },
};

/** Which preset the current settings match, or 'custom'. */
export function presetOf(values) {
  for (const [name, preset] of Object.entries(PRESETS)) {
    if (Object.entries(preset.values).every(([k, v]) => (values[k] ?? DEFAULT_SETTINGS[k]) === v)) return name;
  }
  return 'custom';
}
