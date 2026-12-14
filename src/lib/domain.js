// Domain analysis: registrable domains, punycode decoding, and lookalike /
// typosquat detection against a list of commonly phished brands.
// Pure functions only — no browser APIs — so they can be unit-tested in Node.
import './psl.js';
const PSL = globalThis.__shcPSL;

export const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 'bl.ink',
  'lnkd.in', 's.id', 't.ly', 'v.gd', 'surl.li', 'shorturl.asia',
]);

// Brands that phishing kits imitate most often, with their official domains.
// `generic: true` marks names that are ordinary words, so we only flag exact
// homoglyph matches for them (not typos or "brand-in-subdomain").
// `regional: true` marks brands that run official sites under many country
// endings (google.de, amazon.co.jp), so the bare name on a country ending is only noted.
export const BRANDS = [
  { name: 'google', domains: ['google.com', 'googleusercontent.com', 'gstatic.com', 'googleapis.com', 'youtube.com', 'gmail.com', 'blog.google', 'google-analytics.com'], regional: true },
  { name: 'gmail', domains: ['gmail.com', 'google.com'] },
  { name: 'youtube', domains: ['youtube.com', 'youtu.be', 'ytimg.com', 'youtube-nocookie.com'], regional: true },
  { name: 'facebook', domains: ['facebook.com', 'facebook.net', 'fb.com', 'fbcdn.net'] },
  { name: 'instagram', domains: ['instagram.com', 'cdninstagram.com'] },
  { name: 'whatsapp', domains: ['whatsapp.com', 'whatsapp.net'] },
  { name: 'apple', domains: ['apple.com', 'icloud.com', 'apple.news', 'cdn-apple.com', 'apple-cloudkit.com', 'apple-dns.net'], regional: true },
  { name: 'icloud', domains: ['icloud.com', 'apple.com'], regional: true },
  { name: 'microsoft', domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'outlook.com', 'azure.com', 's-microsoft.com'], regional: true },
  { name: 'microsoftonline', domains: ['microsoftonline.com'] },
  { name: 'outlook', domains: ['outlook.com', 'live.com', 'office.com'] },
  { name: 'office', domains: ['office.com', 'microsoft.com'], generic: true },
  { name: 'live', domains: ['live.com'], generic: true },
  { name: 'amazon', domains: ['amazon.com', 'amazonaws.com', 'amazon.co.uk', 'amazon.de', 'media-amazon.com', 'amazon.jobs', 'ssl-images-amazon.com', 'amazon-adsystem.com', 'amazonaws.com.cn'], regional: true },
  { name: 'paypal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-community.com'] },
  { name: 'netflix', domains: ['netflix.com', 'nflxext.com', 'nflximg.net'] },
  { name: 'twitter', domains: ['twitter.com', 'x.com', 'twimg.com', 't.co', 'ads-twitter.com'] },
  { name: 'linkedin', domains: ['linkedin.com', 'licdn.com', 'lnkd.in'] },
  { name: 'github', domains: ['github.com', 'github.io', 'githubusercontent.com', 'githubassets.com', 'github.blog'] },
  { name: 'gitlab', domains: ['gitlab.com', 'gitlab.io'] },
  { name: 'dropbox', domains: ['dropbox.com', 'dropboxusercontent.com'] },
  { name: 'docusign', domains: ['docusign.com', 'docusign.net'] },
  { name: 'adobe', domains: ['adobe.com', 'adobelogin.com'] },
  { name: 'yahoo', domains: ['yahoo.com', 'yimg.com'], regional: true },
  { name: 'chase', domains: ['chase.com', 'jpmorganchase.com'] },
  { name: 'bankofamerica', domains: ['bankofamerica.com', 'bofa.com'] },
  { name: 'wellsfargo', domains: ['wellsfargo.com'] },
  { name: 'citibank', domains: ['citibank.com', 'citi.com'] },
  { name: 'capitalone', domains: ['capitalone.com'] },
  { name: 'americanexpress', domains: ['americanexpress.com', 'aexp.com'] },
  { name: 'venmo', domains: ['venmo.com'] },
  { name: 'cashapp', domains: ['cash.app', 'cashapp.com', 'square.com'] },
  { name: 'coinbase', domains: ['coinbase.com'] },
  { name: 'binance', domains: ['binance.com'] },
  { name: 'kraken', domains: ['kraken.com'], generic: true },
  { name: 'metamask', domains: ['metamask.io'] },
  { name: 'steamcommunity', domains: ['steamcommunity.com', 'steampowered.com'] },
  { name: 'steampowered', domains: ['steampowered.com', 'steamcommunity.com'] },
  { name: 'discord', domains: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net'] },
  { name: 'roblox', domains: ['roblox.com', 'rbxcdn.com'] },
  { name: 'ebay', domains: ['ebay.com', 'ebayimg.com'], regional: true },
  { name: 'walmart', domains: ['walmart.com', 'wal-mart.com'], regional: true },
  { name: 'spotify', domains: ['spotify.com', 'scdn.co'] },
  { name: 'telegram', domains: ['telegram.org', 't.me', 'telegram.me'] },
  { name: 'usps', domains: ['usps.com'] },
  { name: 'fedex', domains: ['fedex.com'] },
  { name: 'okta', domains: ['okta.com', 'oktacdn.com'] },
  { name: 'zoom', domains: ['zoom.us', 'zoom.com'], generic: true },
  { name: 'slack', domains: ['slack.com', 'slack-edge.com', 'slack.engineering'], generic: true },
];

const OFFICIAL = new Set(BRANDS.flatMap((b) => b.domains));

// Brand top-level domains: only the brand itself can register under these
// (cloud.microsoft, safety.google), so everything under them is official.
const BRAND_TLDS = new Set(['google', 'youtube', 'gmail', 'microsoft', 'apple', 'amazon', 'yahoo', 'netflix', 'chase', 'citi', 'americanexpress', 'amex', 'capitalone', 'adobe', 'linkedin', 'walmart', 'ebay']);

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'country',
  'kim', 'work', 'support', 'rest', 'fit', 'loan', 'men', 'cam', 'icu', 'buzz',
  'monster', 'quest', 'sbs', 'cfd', 'cyou', 'bond', 'vip',
]);

export function isIpAddress(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
}

export function isLocalHost(host) {
  return host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.test') ||
    /^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) || host === '[::1]';
}

/**
 * "login.secure.example.co.uk" -> "example.co.uk", using the full Public Suffix
 * List (src/lib/psl.js), so sites on shared hosts stay separate:
 * "evil.onrender.com" is its own site, not part of "onrender.com".
 */
export function registrableDomain(host) {
  return PSL.registrable(host);
}

// --- Punycode (RFC 3492) decoder ------------------------------------------
// Browsers show internationalized domains as "xn--..." in URL.hostname.
// We decode them so we can spot Cyrillic/Greek characters posing as Latin.
const BASE = 36, T_MIN = 1, T_MAX = 26, SKEW = 38, DAMP = 700;

function adapt(delta, numPoints, firstTime) {
  let k = 0;
  delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  while (delta > ((BASE - T_MIN) * T_MAX) >> 1) {
    delta = Math.floor(delta / (BASE - T_MIN));
    k += BASE;
  }
  return Math.floor(k + ((BASE - T_MIN + 1) * delta) / (delta + SKEW));
}

function digitValue(cp) {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x16; // 0-9 -> 26-35
  if (cp >= 0x41 && cp <= 0x5a) return cp - 0x41; // A-Z -> 0-25
  if (cp >= 0x61 && cp <= 0x7a) return cp - 0x61; // a-z -> 0-25
  return BASE;
}

export function punycodeDecode(input) {
  const output = [];
  const basicEnd = Math.max(0, input.lastIndexOf('-'));
  for (let j = 0; j < basicEnd; j++) output.push(input.charCodeAt(j));

  let n = 128, i = 0, bias = 72;
  for (let idx = basicEnd > 0 ? basicEnd + 1 : 0; idx < input.length;) {
    const oldI = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (idx >= input.length) throw new Error('Invalid punycode');
      const digit = digitValue(input.charCodeAt(idx++));
      if (digit >= BASE) throw new Error('Invalid punycode');
      i += digit * w;
      const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
      if (digit < t) break;
      w *= BASE - t;
    }
    const len = output.length + 1;
    bias = adapt(i - oldI, len, oldI === 0);
    n += Math.floor(i / len);
    i %= len;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

export function toUnicodeHost(host) {
  return String(host).split('.').map((label) => {
    if (!label.startsWith('xn--')) return label;
    try { return punycodeDecode(label.slice(4)); } catch { return label; }
  }).join('.');
}

// --- Lookalike detection ----------------------------------------------------
// Characters that visually resemble Latin letters (Cyrillic, Greek, digits).
const CONFUSABLES = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i',
  'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ӏ': 'l', 'һ': 'h', 'ɡ': 'g', 'ո': 'n', 'ս': 'u',
  'ν': 'v', 'ο': 'o', 'α': 'a', 'ρ': 'p', 'τ': 't', 'κ': 'k', 'ı': 'i', 'ɩ': 'i',
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '9': 'g',
};
const MULTI_CHAR_CONFUSABLES = [['rn', 'm'], ['vv', 'w'], ['cl', 'd']];

/** Reduce a label to a "visual skeleton" so paypa1 and pаypal both become paypal. */
export function skeleton(str) {
  let s = String(str).toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '');
  s = Array.from(s, (ch) => CONFUSABLES[ch] ?? ch).join('').replace(/-/g, '');
  for (const [from, to] of MULTI_CHAR_CONFUSABLES) s = s.split(from).join(to);
  return s;
}

// QWERTY neighbours, for telling a slipped finger (goohle) from a different word (twister).
const KEY_ROWS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
function keysAdjacent(a, b) {
  const pos = (c) => { for (let r = 0; r < KEY_ROWS.length; r++) { const i = KEY_ROWS[r].indexOf(c); if (i >= 0) return [r, i]; } return null; };
  const p = pos(a), q = pos(b);
  return !!p && !!q && Math.abs(p[0] - q[0]) <= 1 && Math.abs(p[1] - q[1]) <= 1;
}

/**
 * For a one-edit typo of `brand`: true when it is the kind a slipped finger makes
 * (a dropped, doubled or extra letter, or a neighbouring key), which typosquatters
 * register. Swapping in a far-away key usually makes a different word (twister).
 */
export function fatFingerTypo(label, brand) {
  if (label.length !== brand.length) return true; // dropped or extra letter
  const diff = [...label].findIndex((c, i) => c !== brand[i]);
  return diff >= 0 && keysAdjacent(label[diff], brand[diff]);
}

function levenshtein(a, b) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 99;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length];
}

/**
 * Returns null, or { brand, reason, official } where reason is one of:
 *  homoglyph      – visually identical to the brand (paypa1, аpple)
 *  typo           – one or two characters off (paypall, amazom)
 *  brand-in-host  – brand used as a subdomain or hyphenated word (paypal-login.com)
 *  brand-fused    – brand fused into a longer word (coinbaseverify.com, robloxfree.app)
 *  official-in-host – full official domain embedded (paypal.com.verify.xyz)
 *  same-name      – exact brand name on an unofficial TLD (paypal.xyz)
 */
export function findLookalike(host) {
  host = String(host).toLowerCase();
  const reg = registrableDomain(host);
  if (OFFICIAL.has(reg) || isIpAddress(host) || BRAND_TLDS.has(host.split('.').pop())) return null;

  const regUnicode = toUnicodeHost(reg);
  const dot = regUnicode.indexOf('.');
  const label = dot === -1 ? regUnicode : regUnicode.slice(0, dot);
  const tld = dot === -1 ? '' : regUnicode.slice(dot + 1);
  const sk = skeleton(label);
  const result = (brand, reason, extra = {}) => ({ brand: brand.name, reason, official: brand.domains[0], tld, ...extra });

  for (const brand of BRANDS) {
    if (label === brand.name) return result(brand, 'same-name');
    if (sk === brand.name) return result(brand, 'homoglyph');
  }

  for (const brand of BRANDS) {
    if (host.includes(`${brand.domains[0]}.`) && !host.endsWith(brand.domains[0])) {
      return result(brand, 'official-in-host');
    }
  }

  for (const brand of BRANDS) {
    if (brand.generic || brand.name.length < 6) continue;
    const max = brand.name.length >= 10 ? 2 : 1;
    const d = levenshtein(sk, brand.name);
    if (d > 0 && d <= max) return result(brand, 'typo', { fatFinger: d > 1 || fatFingerTypo(sk, brand.name) });
  }

  const pieces = toUnicodeHost(host).split(/[.-]/).map(skeleton);
  for (const brand of BRANDS) {
    if (brand.generic || brand.name.length < 5) continue;
    if (pieces.includes(brand.name)) return result(brand, 'brand-in-host');
  }
  // Fused into a longer word: only distinctive names (6+ letters), so "chase" in
  // "purchase" or "adobe" in a word doesn't count. Companies fuse their own names
  // into service domains all the time (googletagmanager.com), so this only counts
  // on a free hosting platform or a country second-level ending (the suffix has
  // more than one label: blogspot.com, netlify.app, com.br) or a high-abuse ending.
  const hostedOrRisky = tld.includes('.') || SUSPICIOUS_TLDS.has(tld);
  for (const brand of BRANDS) {
    if (!hostedOrRisky) break;
    if (brand.generic || brand.name.length < 6) continue;
    if (pieces.some((p) => p !== brand.name && p.includes(brand.name))) return result(brand, 'brand-fused');
  }
  return null;
}

/** Phishing checks for the page's own URL. */
/** The failing domain checks serious enough to show the full-page block warning. */
export function blockReasons(urlString) {
  return analyzeDomain(urlString).filter((c) => c.status === 'fail' && (c.id === 'lookalike' || c.id === 'url-userinfo'));
}

export function analyzeDomain(urlString) {
  let url;
  try { url = new URL(urlString); } catch {
    return [{ id: 'domain', label: 'Domain', status: 'unknown', detail: 'Could not parse this URL.' }];
  }
  const host = url.hostname.toLowerCase();
  const reg = registrableDomain(host);
  const checks = [];

  if (url.username || url.password) {
    checks.push({
      id: 'url-userinfo', label: 'Hidden real address ("@" trick)', status: 'fail', critical: true, penalty: 50,
      detail: `Everything before "@" in the address is ignored. You are actually on ${host}.`,
    });
  }

  if (isLocalHost(host)) {
    checks.push({ id: 'local', label: 'Local address', status: 'info', detail: `${host} is a local / development address.` });
    return checks;
  }

  if (isIpAddress(host)) {
    checks.push({
      id: 'ip-host', label: 'Raw IP address', status: 'warn', penalty: 20,
      detail: 'Legitimate public sites almost always use a domain name instead of a numeric address.',
    });
  }

  if (host.includes('xn--')) {
    checks.push({
      id: 'punycode', label: 'Internationalized domain', status: 'warn', penalty: 15,
      detail: `Shown as "${toUnicodeHost(host)}". Non-Latin characters can imitate familiar letters.`,
    });
  }

  const match = findLookalike(host);
  if (OFFICIAL.has(reg)) {
    checks.push({ id: 'lookalike', label: 'Lookalike domain', status: 'pass', detail: `${reg} is a known official domain.` });
  } else if (!match) {
    checks.push({
      id: 'lookalike', label: 'Lookalike domain', status: 'pass',
      detail: `Doesn't resemble any of ${BRANDS.length} commonly phished brands.`,
    });
  } else {
    const isCcTld = /^[a-z]{2}$/.test(match.tld.split('.').pop());
    // A one- or two-letter typo blocks the page, except on a country ending the brand
    // doesn't use, where it is often a real local site (paypay.ne.jp, telegra.ph).
    // Endings sold worldwide as generic ones (.co, .io, .me …) still count as strong.
    const last = match.tld.split('.').pop();
    const ownTlds = BRANDS.find((b) => b.name === match.brand).domains.map((d) => d.slice(d.indexOf('.') + 1));
    const typoStrong = match.fatFinger !== false && (!isCcTld || ownTlds.includes(match.tld) || SUSPICIOUS_TLDS.has(last) ||
      ['co', 'io', 'me', 'cc', 'ws', 'to', 'ly', 'ai', 'gg', 'tv'].includes(last));
    const regional = !!BRANDS.find((b) => b.name === match.brand).regional;
    const map = {
      homoglyph: { status: 'fail', critical: true, penalty: 60, detail: `"${toUnicodeHost(reg)}" is visually identical to ${match.official}, but it is a different site.` },
      'official-in-host': { status: 'fail', critical: true, penalty: 60, detail: `The address starts with ${match.official}, but the real site is ${reg}.` },
      typo: typoStrong
        ? { status: 'fail', penalty: 40, detail: `"${reg}" is one or two letters away from ${match.official} — a classic typosquat.` }
        : { status: 'warn', penalty: 20, detail: `"${reg}" is one or two letters away from ${match.official}. Check it's the site you meant.` },
      'brand-in-host': { status: 'warn', penalty: 25, detail: `Uses the name "${match.brand}" but is not an official ${match.brand} domain (${match.official}).` },
      'brand-fused': { status: 'warn', penalty: 20, detail: `Has the name "${match.brand}" inside a longer word, but is not an official ${match.brand} domain (${match.official}).` },
      'same-name': isCcTld && regional
        ? { status: 'info', detail: `Looks like a regional ${match.brand} site. The main official domain is ${match.official}.` }
        : { status: 'warn', penalty: 20, detail: `Uses the name "${match.brand}" on .${match.tld}. The official site is ${match.official}.` },
    };
    const entry = map[match.reason];
    const imitates = ['homoglyph', 'official-in-host'].includes(match.reason) || (match.reason === 'typo' && entry.status === 'fail');
    const label = imitates ? `Imitates ${match.official}` : match.reason === 'typo' ? `Similar to ${match.official}` : `Uses the name of ${match.official}`;
    checks.push({ id: 'lookalike', label, ...entry });
  }

  const tld = host.split('.').pop();
  if (SUSPICIOUS_TLDS.has(tld)) {
    checks.push({
      id: 'tld', label: `High-abuse domain ending (.${tld})`, status: 'warn', penalty: 10,
      detail: 'This ending is cheap to register and shows up a lot in spam and phishing reports. Not proof of anything by itself.',
    });
  }

  if (host.split('.').length >= 5) {
    checks.push({
      id: 'subdomains', label: 'Unusually deep subdomain', status: 'warn', penalty: 10,
      detail: `Long addresses like ${host} are often used to push the real domain (${reg}) out of view.`,
    });
  }
  return checks;
}
