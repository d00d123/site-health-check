// Tracking codes added to links by ad and email platforms. They identify the
// campaign (and often you) but do nothing for the page itself. Removed from page
// and frame addresses by the declarativeNetRequest rules in
// src/rules/tracking-params.json, which is generated from this list by
// buildTrackingRules(); regenerate it after editing the list.
export const TRACKING_PARAMS = [
  // Google Analytics campaign tags
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'utm_id', 'utm_name',
  'utm_source_platform', 'utm_creative_format', 'utm_marketing_tactic', 'utm_reader', 'utm_referrer',
  'utm_social', 'utm_social-type', 'utm_brand', 'utm_place', 'utm_pubreferrer', 'utm_swu', 'utm_viz_id', 'utm_cid',
  // Ad click identifiers
  'fbclid', 'gclid', 'gclsrc', 'dclid', 'gbraid', 'wbraid', 'msclkid', 'yclid', 'twclid', 'ttclid', 'li_fat_id', 'igshid',
  // Email marketing
  'mc_cid', 'mc_eid', '_hsenc', '_hsmi', 'mkt_tok', 'vero_id', 'vero_conv', 'oly_anon_id', 'oly_enc_id', 'rb_clickid', 's_cid',
  // Other
  '_openstat', 'wickedid',
];

// If a link carries a signature, the signature may cover the whole query string
// (pre-signed downloads, some email verification and magic-login links), so
// removing anything would break it. These parameters mark such links.
export const SIGNATURE_PARAMS = ['x-amz-signature', 'x-goog-signature', 'signature', 'sig', 'hmac', 'token'];

/**
 * The declarativeNetRequest rule set built from TRACKING_PARAMS. Each code gets
 * two plain-text rules (`?code=` and `&code=`), which are cheap to match.
 * A single regular expression covering every code is too large for Chrome's
 * regex memory limit and would be silently ignored. Every rule removes all the
 * listed codes at once, so one redirect cleans the whole address.
 */
export function buildTrackingRules(params = TRACKING_PARAMS) {
  const action = { type: 'redirect', redirect: { transform: { queryTransform: { removeParams: params } } } };
  const rules = [];
  let id = 1;
  for (const param of params) {
    for (const sep of ['?', '&']) {
      rules.push({
        id: id++,
        priority: 1,
        action,
        condition: {
          urlFilter: `${sep}${param}=`,
          resourceTypes: ['main_frame', 'sub_frame'],
          requestMethods: ['get'],
          // Tools where campaign tags are the actual subject.
          excludedRequestDomains: ['analytics.google.com', 'tagassistant.google.com', 'ga-dev-tools.google'],
        },
      });
    }
  }
  // Higher priority "allow" rules: a signed link is left exactly as it is.
  for (const param of SIGNATURE_PARAMS) {
    for (const sep of ['?', '&']) {
      rules.push({
        id: id++,
        priority: 2,
        action: { type: 'allow' },
        condition: { urlFilter: `${sep}${param}=`, resourceTypes: ['main_frame', 'sub_frame'], requestMethods: ['get'] },
      });
    }
  }
  return rules;
}
