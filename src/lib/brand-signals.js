// Content-based brand impersonation scoring: does this page *look like* a
// well-known brand's login page while not being on that brand's own domains?
// URL checks (domain.js) miss a PayPal kit hosted on "secure-update-4471.top";
// this looks at what the page shows instead.
//
// Pure functions, no browser APIs. The scoring core lives in
// src/content/brand-core.js, shared with the in-page check (src/content/brand.js).
//
// signals (collected by src/content/brand.js; every field optional):
//   title, site          strings: document.title, og:site_name / application-name / apple-mobile-web-app-title
//   headings[], buttons[] short visible texts that mention a brand or a sign-in word
//   logos[]              alt / aria-label / file-name text of logo images and the favicon
//   copyright            the "© 2024 Example" line
//   password, otp, card, seed   counts of credential fields (seed = wallet recovery phrase)
//   formHosts[]          hosts that credential forms post to
//   php                  true when a credential form posts to a .php script
//   assetHosts[]         hosts of images / icons / stylesheets that belong to a known brand's CDN
//   demo                 true when the page has <meta name="shc-demo" content="brand-test">.
//                        Only honoured on localhost, so the local demo page can be analysed;
//                        it changes nothing for real sites.
import { registrableDomain, isLocalHost } from './domain.js';

import '../content/brand-core.js';

const { cleanSignals, brandRelevant, brandAssetHost, scoreCore } = globalThis.__shcBrandCore;

export { cleanSignals, brandRelevant, brandAssetHost };

/**
 * @returns {{ brand: string|null, brandId: string|null, official: string|null, score: number,
 *   confidence: 'high'|'medium'|'low'|null, reasons: string[], hotlink: boolean }}
 */
export function scoreBrandSignals(signals, pageUrl) {
  return scoreCore(signals, pageUrl, { registrableDomain, isLocalHost });
}
