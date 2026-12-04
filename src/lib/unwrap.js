// Link unwrapper: reveals where "protected" and redirect links really go,
// entirely offline. Handles Microsoft Safe Links, Proofpoint URL Defense
// (v1/v2/v3), Barracuda, Google/Facebook/LinkedIn/Slack/YouTube redirects,
// generic ?url= style redirect parameters (plain or base64), and nesting.
// Pure functions only, so it runs the same in the toolkit, extension pages and Node.

const MAX_DEPTH = 6;

// Known wrappers whose destination is inside the URL.
// match(url) → destination string or null.
const WRAPPERS = [
  {
    name: 'Microsoft Safe Links',
    test: (u) => u.hostname.endsWith('.safelinks.protection.outlook.com') || u.hostname === 'safelinks.protection.outlook.com',
    extract: (u) => u.searchParams.get('url'),
  },
  {
    name: 'Proofpoint URL Defense (v3)',
    test: (u) => /(^|\.)urldefense\.com$/.test(u.hostname) && u.pathname.startsWith('/v3/'),
    extract: (u, raw) => decodeProofpointV3(raw),
  },
  {
    name: 'Proofpoint URL Defense (v2)',
    test: (u) => /(^|\.)urldefense\.proofpoint\.com$/.test(u.hostname) && u.pathname.startsWith('/v2/'),
    extract: (u) => {
      const v = u.searchParams.get('u');
      return v ? safeDecode(v.replace(/-/g, '%').replace(/_/g, '/')) : null;
    },
  },
  {
    name: 'Proofpoint URL Defense (v1)',
    test: (u) => /(^|\.)urldefense\.proofpoint\.com$/.test(u.hostname) && u.pathname.startsWith('/v1/'),
    extract: (u) => u.searchParams.get('u'),
  },
  {
    name: 'Barracuda Link Protection',
    test: (u) => /(^|\.)linkprotect\.cudasvc\.com$/.test(u.hostname),
    extract: (u) => u.searchParams.get('a'),
  },
  {
    name: 'Google redirect',
    test: (u) => /^(www\.)?google\.[a-z.]{2,6}$/.test(u.hostname) && u.pathname === '/url',
    extract: (u) => u.searchParams.get('q') || u.searchParams.get('url'),
  },
  {
    name: 'Facebook link shim',
    test: (u) => /^(l|lm)\.facebook\.com$/.test(u.hostname) || /^l\.messenger\.com$/.test(u.hostname) || /^l\.instagram\.com$/.test(u.hostname),
    extract: (u) => u.searchParams.get('u'),
  },
  {
    name: 'LinkedIn redirect',
    test: (u) => /(^|\.)linkedin\.com$/.test(u.hostname) && u.pathname.startsWith('/redir/'),
    extract: (u) => u.searchParams.get('url'),
  },
  {
    name: 'Slack redirect',
    test: (u) => u.hostname === 'slack-redir.net',
    extract: (u) => u.searchParams.get('url'),
  },
  {
    name: 'YouTube redirect',
    test: (u) => /(^|\.)youtube\.com$/.test(u.hostname) && u.pathname === '/redirect',
    extract: (u) => u.searchParams.get('q'),
  },
];

// Wrappers whose destination is NOT in the link (looked up on their server).
const OPAQUE = [
  { name: 'Mimecast', test: (u) => /(^|\.)mimecast\.com$/.test(u.hostname) && /^\/s\//.test(u.pathname) },
  { name: 'Mailchimp click tracking', test: (u) => /(^|\.)list-manage\.com$/.test(u.hostname) && u.pathname.includes('/track/click') },
  { name: 'SendGrid click tracking', test: (u) => /\.ct\.sendgrid\.net$/.test(u.hostname) },
  { name: 'HubSpot click tracking', test: (u) => /(^|\.)hubspotlinks\.com$/.test(u.hostname) || /(^|\.)hs-sites\.com$/.test(u.hostname) && u.pathname.startsWith('/e3t/') },
  { name: 'Constant Contact click tracking', test: (u) => /^r20\.rs6\.net$/.test(u.hostname) },
  { name: 'Salesforce click tracking', test: (u) => /^click\.[a-z0-9.-]+\.(com|net)$/.test(u.hostname) && /\/(\?qs=|ls\/click)/.test(u.pathname + u.search) },
];

// Query parameters commonly used by open redirects and click trackers.
// Strong names mean "go here" on any page. Weak names (q, u, r, next…) are also
// used for searches and sign-in flows, so they only count on redirect-style paths:
// https://www.bing.com/search?q=https://… is a search, not a redirect.
const STRONG_REDIRECT_PARAMS = ['url', 'target', 'dest', 'destination', 'redirect', 'redirect_url', 'redirect_uri',
  'redir', 'link', 'out', 'goto', 'returnurl', 'return_url'];
const WEAK_REDIRECT_PARAMS = ['u', 'q', 'r', 'to', 'next', 'continue', 'return'];
const REDIRECT_PATH = /^\/(?:url|out|outbound|redirect|redir|r|click|go|goto|l|l\.php|link|links|away|leave|exit|track|jump)(?:\/|\.php)?$/i;

function safeDecode(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

function base64UrlDecode(s) {
  try {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
    const bin = typeof atob === 'function' ? atob(padded) : Buffer.from(padded, 'base64').toString('binary');
    return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch {
    return null;
  }
}

// Proofpoint v3: https://urldefense.com/v3/__<url with * placeholders>__;<base64url bytes>!!<signature>
// Each "*" takes the next character from the decoded bytes; "**X" takes a run
// whose length is given by X (A=2, B=3, … per Proofpoint's published decoder).
const RUN_VALUES = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
export function decodeProofpointV3(raw) {
  const m = /\/v3\/__(.+?)__;([^!]*)!/.exec(String(raw));
  if (!m) return null;
  const [, url, encoded] = m;
  const replacements = encoded ? Array.from(base64UrlDecode(encoded) ?? '') : [];
  let i = 0;
  return url.replace(/\*(\*.)?/g, (token, run) => {
    const len = run ? RUN_VALUES.indexOf(run[1]) + 2 : 1;
    if (run && len < 2) return token;
    const chunk = replacements.slice(i, i + len).join('');
    i += len;
    return chunk;
  });
}

function parseHttp(s) {
  if (typeof s !== 'string') return null;
  const t = s.trim();
  if (!/^https?:\/\//i.test(t)) return null;
  try { return new URL(t); } catch { return null; }
}

/** A redirect-style parameter whose value is a full web address (plain, encoded or base64). */
function genericRedirect(u) {
  const redirectPath = REDIRECT_PATH.test(u.pathname);
  for (const [key, value] of u.searchParams) {
    const k = key.toLowerCase();
    if (!value || !(STRONG_REDIRECT_PARAMS.includes(k) || (redirectPath && WEAK_REDIRECT_PARAMS.includes(k)))) continue;
    const direct = parseHttp(value) ?? parseHttp(safeDecode(value));
    if (direct) return { name: `Redirect via ?${key}=`, url: direct.href };
    if (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(value)) {
      const decoded = parseHttp(base64UrlDecode(value));
      if (decoded) return { name: `Redirect via ?${key}= (base64-encoded)`, url: decoded.href };
    }
  }
  return null;
}

/**
 * @param {string} raw  a web address
 * @returns {{
 *   input: string, final: string, changed: boolean,
 *   steps: Array<{ via: string, from: string, to: string }>,
 *   opaque: string|null,           // wrapper whose destination can't be read offline
 *   hiddenScheme: string|null,     // e.g. 'javascript:' wrapped inside a redirect
 * }}
 */
export function unwrapUrl(raw) {
  const input = String(raw ?? '').trim();
  const result = { input, final: input, changed: false, steps: [], opaque: null, hiddenScheme: null };
  let current = input;
  for (let depth = 0; depth < MAX_DEPTH; depth++) {
    let u;
    try { u = new URL(current); } catch { break; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') break;

    let next = null;
    let via = null;
    const known = WRAPPERS.find((w) => { try { return w.test(u); } catch { return false; } });
    if (known) {
      const target = known.extract(u, current);
      if (target) {
        const t = String(target).trim();
        const parsed = parseHttp(t) ?? parseHttp(safeDecode(t));
        if (parsed) { next = parsed.href; via = known.name; }
        else if (/^(javascript|data|vbscript|file):/i.test(t)) { result.hiddenScheme = t.split(':')[0].toLowerCase() + ':'; }
      }
    } else {
      const opaque = OPAQUE.find((o) => { try { return o.test(u); } catch { return false; } });
      if (opaque) { result.opaque = opaque.name; break; }
      const generic = genericRedirect(u);
      if (generic) { next = generic.url; via = generic.name; }
    }

    if (!next || next === current) break;
    result.steps.push({ via, from: current, to: next });
    current = next;
  }
  result.final = current;
  result.changed = result.steps.length > 0;
  return result;
}
