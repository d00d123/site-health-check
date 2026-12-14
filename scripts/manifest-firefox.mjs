// Turns the Chrome MV3 manifest into one Firefox accepts. Pure function, no I/O.
//
// Firefox MV3 differences handled here:
// - No background service workers: use an event page (`background.scripts`),
//   which supports ES modules via `type: "module"`.
// - Signing MV3 add-ons requires `browser_specific_settings.gecko.id`.
// - Content scripts with `world: "MAIN"` need Firefox 128+.
// - New AMO submissions must declare `data_collection_permissions`.
// - Chrome-only keys / permissions are dropped (Firefox warns or rejects them).

export const GECKO_ID = 'site-health-check@example.com';
export const MIN_FIREFOX = '128.0';

// Manifest keys Firefox doesn't support.
const CHROME_ONLY_KEYS = [
  'minimum_chrome_version', 'key', 'update_url', 'externally_connectable', 'side_panel',
  'offline_enabled', 'storage', 'oauth2', 'export', 'import',
  'differential_fingerprint', 'event_rules', 'file_browser_handlers', 'input_components',
];

// API permissions that exist only in Chromium.
export const CHROME_ONLY_PERMISSIONS = new Set([
  'background', 'offscreen', 'sidePanel', 'tabGroups', 'favicon', 'readingList', 'fontSettings',
  'processes', 'tts', 'ttsEngine', 'tabCapture', 'desktopCapture', 'pageCapture', 'contentSettings',
  'gcm', 'power', 'printing', 'printerProvider', 'documentScan', 'certificateProvider', 'platformKeys',
  'loginState', 'wallpaper', 'debugger', 'system.cpu', 'system.memory', 'system.display',
  'system.storage', 'enterprise.deviceAttributes', 'enterprise.hardwarePlatform',
  'enterprise.networkingAttributes', 'enterprise.platformKeys', 'downloads.shelf', 'downloads.ui',
  'transientBackground', 'accessibilityFeatures.read', 'accessibilityFeatures.modify',
]);

const clone = (v) => JSON.parse(JSON.stringify(v));

/**
 * @param {object} manifest  the Chrome manifest (not modified)
 * @param {object} [opts]
 * @param {string} [opts.id]
 * @param {string} [opts.minVersion]
 * @param {{ required: string[], optional?: string[] }} [opts.dataCollection]
 */
export function toFirefoxManifest(manifest, {
  id = GECKO_ID,
  minVersion = MIN_FIREFOX,
  // Domain age (opt-in) sends the visited site's domain to rdap.org.
  dataCollection = { required: ['none'], optional: ['browsingActivity'] },
} = {}) {
  const m = clone(manifest);
  for (const k of CHROME_ONLY_KEYS) delete m[k];

  if (m.background) {
    const { service_worker: sw, scripts, type, ...rest } = m.background;
    const list = scripts?.length ? scripts : sw ? [sw] : [];
    m.background = { ...rest, scripts: list };
    if (type) m.background.type = type;
    delete m.background.persistent; // MV3 background pages are always non-persistent
  }

  for (const key of ['permissions', 'optional_permissions']) {
    if (!Array.isArray(m[key])) continue;
    m[key] = m[key].filter((p) => !CHROME_ONLY_PERMISSIONS.has(p));
    if (!m[key].length) delete m[key];
  }

  if (Array.isArray(m.web_accessible_resources)) {
    // Firefox doesn't support `use_dynamic_url` (warns on install, flagged by AMO's linter).
    m.web_accessible_resources = m.web_accessible_resources.map(({ use_dynamic_url, ...r }) => r);
  }

  if (m.incognito === 'split') delete m.incognito; // Firefox only supports "spanning" / "not_allowed"

  const bss = m.browser_specific_settings ?? {};
  m.browser_specific_settings = {
    ...bss,
    gecko: {
      ...(bss.gecko ?? {}),
      id,
      strict_min_version: minVersion,
      ...(dataCollection ? { data_collection_permissions: dataCollection } : {}),
    },
  };
  return m;
}
