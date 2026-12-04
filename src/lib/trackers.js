// Third-party tracker classification and tracking checks.

// Registrable domain -> [display name, category]
const TRACKERS = {
  'doubleclick.net': ['Google Ads (DoubleClick)', 'ads'],
  'googlesyndication.com': ['Google AdSense', 'ads'],
  'googleadservices.com': ['Google Ads', 'ads'],
  'google-analytics.com': ['Google Analytics', 'analytics'],
  'googletagmanager.com': ['Google Tag Manager', 'tag-manager'],
  'facebook.net': ['Meta Pixel', 'social'],
  'facebook.com': ['Facebook', 'social'],
  'hotjar.com': ['Hotjar', 'session-recording'],
  'hotjar.io': ['Hotjar', 'session-recording'],
  'fullstory.com': ['FullStory', 'session-recording'],
  'mouseflow.com': ['Mouseflow', 'session-recording'],
  'clarity.ms': ['Microsoft Clarity', 'session-recording'],
  'smartlook.com': ['Smartlook', 'session-recording'],
  'logrocket.io': ['LogRocket', 'session-recording'],
  'crazyegg.com': ['Crazy Egg', 'session-recording'],
  'segment.io': ['Segment', 'analytics'],
  'segment.com': ['Segment', 'analytics'],
  'mixpanel.com': ['Mixpanel', 'analytics'],
  'amplitude.com': ['Amplitude', 'analytics'],
  'heap.io': ['Heap', 'analytics'],
  'heapanalytics.com': ['Heap', 'analytics'],
  'scorecardresearch.com': ['comScore', 'analytics'],
  'quantserve.com': ['Quantcast', 'analytics'],
  'chartbeat.com': ['Chartbeat', 'analytics'],
  'chartbeat.net': ['Chartbeat', 'analytics'],
  'omtrdc.net': ['Adobe Analytics', 'analytics'],
  'demdex.net': ['Adobe Audience Manager', 'data-broker'],
  'everesttech.net': ['Adobe Advertising', 'ads'],
  'criteo.com': ['Criteo', 'ads'],
  'criteo.net': ['Criteo', 'ads'],
  'taboola.com': ['Taboola', 'ads'],
  'outbrain.com': ['Outbrain', 'ads'],
  'adnxs.com': ['Xandr (AppNexus)', 'ads'],
  'adsrvr.org': ['The Trade Desk', 'ads'],
  'rubiconproject.com': ['Magnite', 'ads'],
  'pubmatic.com': ['PubMatic', 'ads'],
  'openx.net': ['OpenX', 'ads'],
  'amazon-adsystem.com': ['Amazon Ads', 'ads'],
  'bing.com': ['Microsoft Ads (Bing)', 'ads'],
  'ads-twitter.com': ['X (Twitter) Ads', 'ads'],
  'licdn.com': ['LinkedIn Insight', 'social'],
  'tiktok.com': ['TikTok Pixel', 'social'],
  'pinterest.com': ['Pinterest Tag', 'social'],
  'snapchat.com': ['Snap Pixel', 'social'],
  'reddit.com': ['Reddit Pixel', 'social'],
  'hs-analytics.net': ['HubSpot Analytics', 'analytics'],
  'hubspot.com': ['HubSpot', 'analytics'],
  'optimizely.com': ['Optimizely', 'analytics'],
  'branch.io': ['Branch', 'analytics'],
  'appsflyer.com': ['AppsFlyer', 'analytics'],
  'yandex.ru': ['Yandex Metrica', 'analytics'],
  'bluekai.com': ['Oracle BlueKai', 'data-broker'],
  'liveramp.com': ['LiveRamp', 'data-broker'],
  'rlcdn.com': ['LiveRamp', 'data-broker'],
  'tapad.com': ['Tapad', 'data-broker'],
  'tiqcdn.com': ['Tealium', 'tag-manager'],
  // Known, non-tracking third parties (listed so they aren't counted as trackers)
  'cookielaw.org': ['OneTrust', 'consent'],
  'onetrust.com': ['OneTrust', 'consent'],
  'sentry.io': ['Sentry', 'monitoring'],
  'nr-data.net': ['New Relic', 'monitoring'],
  'newrelic.com': ['New Relic', 'monitoring'],
  'cloudflare.com': ['Cloudflare', 'cdn'],
  'cloudflareinsights.com': ['Cloudflare Web Analytics', 'monitoring'],
  'jsdelivr.net': ['jsDelivr', 'cdn'],
  'unpkg.com': ['unpkg', 'cdn'],
  'gstatic.com': ['Google Static', 'cdn'],
  'googleapis.com': ['Google APIs / Fonts', 'cdn'],
  'intercom.io': ['Intercom', 'support'],
};

const CATEGORY_LABELS = {
  ads: 'Advertising', analytics: 'Analytics', social: 'Social', 'session-recording': 'Session recording',
  'tag-manager': 'Tag manager', 'data-broker': 'Data broker', consent: 'Consent', monitoring: 'Monitoring',
  cdn: 'CDN', support: 'Support',
};
const TRACKING = new Set(['ads', 'analytics', 'social', 'session-recording', 'tag-manager', 'data-broker']);

export function lookupTracker(domain) {
  const entry = TRACKERS[domain];
  return entry ? { name: entry[0], category: entry[1], tracking: TRACKING.has(entry[1]) } : null;
}

/** Sorted unique tracker names, or null if third parties weren't measured. */
export function listTrackers(thirdParty) {
  if (!thirdParty) return null;
  const names = Object.keys(thirdParty).map(lookupTracker).filter((t) => t?.tracking).map((t) => t.name);
  return [...new Set(names)].sort();
}

const RELOAD_HINT = 'Reload the page with the extension running to measure this.';

/** thirdParty: { registrableDomain: requestCount } or null if not measured. */
export function analyzeTrackers(thirdParty) {
  if (!thirdParty) {
    return [{ id: 'trackers', label: 'Known trackers', status: 'unknown', detail: RELOAD_HINT }];
  }
  const entries = Object.entries(thirdParty).sort((a, b) => b[1] - a[1]);
  const trackers = [];
  for (const [domain, count] of entries) {
    const t = lookupTracker(domain);
    if (t?.tracking) trackers.push({ domain, count, ...t });
  }
  const uniqueNames = [...new Set(trackers.map((t) => t.name))];
  const checks = [];

  // Group names by category for the detail line
  const byCat = {};
  for (const t of trackers) (byCat[t.category] ??= new Set()).add(t.name);
  const grouped = Object.entries(byCat).map(([c, names]) => `${CATEGORY_LABELS[c]}: ${[...names].join(', ')}`).join(' · ');

  const n = uniqueNames.length;
  if (n === 0) checks.push({ id: 'trackers', label: 'Known trackers', status: 'pass', detail: 'No known trackers contacted.' });
  else if (n <= 3) checks.push({ id: 'trackers', label: `Known trackers (${n})`, status: 'warn', penalty: 8, detail: grouped });
  else if (n <= 9) checks.push({ id: 'trackers', label: `Known trackers (${n})`, status: 'warn', penalty: 15, detail: grouped });
  else checks.push({ id: 'trackers', label: `Known trackers (${n})`, status: 'fail', penalty: 30, detail: grouped });

  const recorders = [...(byCat['session-recording'] ?? [])];
  checks.push(recorders.length
    ? {
      id: 'session-recording', label: 'Session recording', status: 'fail', penalty: 20,
      detail: `${recorders.join(', ')} can replay your mouse movements, clicks and typing.`,
    }
    : { id: 'session-recording', label: 'Session recording', status: 'pass', detail: 'No session-replay scripts found.' });

  const top = entries.slice(0, 8).map(([d]) => d).join(', ');
  checks.push({
    id: 'third-parties', label: `Third-party domains (${entries.length})`,
    status: entries.length > 30 ? 'warn' : 'info', penalty: 8,
    detail: entries.length ? `Most requested: ${top}${entries.length > 8 ? ', …' : ''}` : 'Only first-party requests.',
  });
  return checks;
}
