// Turns the static "remove tracking codes" rule set on or off to match the
// `stripTracking` setting. The rules themselves run inside the browser
// (declarativeNetRequest), so no page is slowed down and nothing is read.
import { DEFAULT_SETTINGS, PAUSED_KEY } from '../lib/settings.js';

const RULESET = 'tracking_params';

async function sync() {
  if (!chrome.declarativeNetRequest?.updateEnabledRulesets) return;
  const { stripTracking } = await chrome.storage.local.get({ stripTracking: DEFAULT_SETTINGS.stripTracking });
  const enabled = await chrome.declarativeNetRequest.getEnabledRulesets().catch(() => []);
  const on = enabled.includes(RULESET);
  if (stripTracking && !on) await chrome.declarativeNetRequest.updateEnabledRulesets({ enableRulesetIds: [RULESET] });
  if (!stripTracking && on) await chrome.declarativeNetRequest.updateEnabledRulesets({ disableRulesetIds: [RULESET] });
}

// Paused sites get a higher-priority "allow" rule, so addresses on them keep their codes.
const PAUSE_RULE_BASE = 10000;
async function syncPaused() {
  if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
  const { [PAUSED_KEY]: paused } = await chrome.storage.local.get({ [PAUSED_KEY]: [] });
  const old = (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id >= PAUSE_RULE_BASE).map((r) => r.id);
  const addRules = paused.slice(0, 500).map((domain, i) => ({
    id: PAUSE_RULE_BASE + i, priority: 3, action: { type: 'allow' },
    condition: { requestDomains: [domain], resourceTypes: ['main_frame', 'sub_frame'] },
  }));
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old, addRules });
}

export function register() {
  // Enabled rule sets persist across restarts; an install or update resets them to
  // the manifest default. So sync then, not on every service-worker wake-up.
  chrome.runtime.onInstalled.addListener(() => { sync().catch(() => {}); });
  chrome.runtime.onStartup.addListener(() => { sync().catch(() => {}); });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.stripTracking) sync().catch(() => {});
    if (area === 'local' && changes[PAUSED_KEY]) syncPaused().catch(() => {});
  });
}
