// Self-service investigation: detects what the user pasted (link, domain, IP,
// file hash, email) and builds links to well-known public scanning and
// threat-intel services. Pure functions only — nothing is fetched here; the UI
// opens a service only when the user clicks it.
//
// Privacy: full web addresses can contain session tokens or personal data, so
// by default only the domain is shared. Each link says exactly what it shares.

const enc = encodeURIComponent;

export const CATEGORIES = {
  reputation: { title: 'Is it known to be malicious?', description: 'Blocklists, antivirus engines and scan history.' },
  security: { title: 'How well is the site secured?', description: 'Encryption and security-header grading.' },
  domain: { title: 'Who is behind the domain?', description: 'Registration, certificates, DNS and history.' },
  ip: { title: 'What is this server?', description: 'Abuse reports and open services for an IP address.' },
  file: { title: 'Is this file known malware?', description: 'Look up a file by its fingerprint (hash), without uploading it.' },
  account: { title: 'Has my account leaked?', description: 'Breach and password-leak checks.' },
};

/**
 * Each service: accepts = input types it can look up; build(value, type) → URL.
 * `note` warns about anything non-obvious (e.g. results being public).
 */
export const SERVICES = [
  // Reputation
  {
    id: 'virustotal', name: 'VirusTotal', category: 'reputation', accepts: ['url', 'domain', 'ip', 'hash'],
    description: 'Checks against 70+ antivirus and blocklist engines.',
    build: (v, t) => (t === 'domain' ? `https://www.virustotal.com/gui/domain/${enc(v)}`
      : t === 'ip' ? `https://www.virustotal.com/gui/ip-address/${enc(v)}`
        : t === 'hash' ? `https://www.virustotal.com/gui/file/${enc(v)}`
          : `https://www.virustotal.com/gui/search/${enc(enc(v))}`), // the VirusTotal UI expects double-encoded URLs
  },
  {
    id: 'safebrowsing', name: 'Google Safe Browsing', category: 'reputation', accepts: ['url', 'domain'],
    description: 'Whether Google currently flags the site as dangerous.',
    build: (v) => `https://transparencyreport.google.com/safe-browsing/search?url=${enc(v)}`,
  },
  {
    id: 'urlscan', name: 'urlscan.io', category: 'reputation', accepts: ['domain', 'ip'],
    description: 'Screenshots and details from earlier scans of the site.',
    note: 'Shows existing scans. New scans you submit there can be public.',
    build: (v, t) => (t === 'ip' ? `https://urlscan.io/ip/${enc(v)}` : `https://urlscan.io/domain/${enc(v)}`),
  },
  {
    id: 'urlhaus', name: 'URLhaus', category: 'reputation', accepts: ['url', 'domain', 'ip'],
    description: 'abuse.ch database of sites spreading malware.',
    build: (v) => `https://urlhaus.abuse.ch/browse.php?search=${enc(v)}`,
  },
  {
    id: 'urlvoid', name: 'URLVoid', category: 'reputation', accepts: ['domain'],
    description: 'Domain reputation across 30+ blocklists.',
    build: (v) => `https://www.urlvoid.com/scan/${enc(v)}/`,
  },
  // Site security
  {
    id: 'ssllabs', name: 'SSL Labs', category: 'security', accepts: ['domain'],
    description: 'In-depth grade of the site\'s HTTPS setup.',
    build: (v) => `https://www.ssllabs.com/ssltest/analyze.html?d=${enc(v)}&hideResults=on`,
  },
  {
    id: 'securityheaders', name: 'Security Headers', category: 'security', accepts: ['url', 'domain'],
    description: 'Grades the site\'s security headers.',
    build: (v) => `https://securityheaders.com/?q=${enc(v)}&hide=on&followRedirects=on`,
  },
  {
    id: 'observatory', name: 'MDN HTTP Observatory', category: 'security', accepts: ['domain'],
    description: 'Mozilla\'s scan of web security best practices.',
    build: (v) => `https://developer.mozilla.org/en-US/observatory/analyze?host=${enc(v)}`,
  },
  // Domain intelligence
  {
    id: 'icann', name: 'ICANN Lookup', category: 'domain', accepts: ['domain'],
    description: 'Official registration record (WHOIS/RDAP): who registered it and when.',
    build: (v) => `https://lookup.icann.org/en/lookup?name=${enc(v)}`,
  },
  {
    id: 'crtsh', name: 'crt.sh', category: 'domain', accepts: ['domain'],
    description: 'Every HTTPS certificate issued for the domain.',
    build: (v) => `https://crt.sh/?q=${enc(v)}`,
  },
  {
    id: 'dig', name: 'Google Dig', category: 'domain', accepts: ['domain'],
    description: 'DNS records for the domain.',
    build: (v) => `https://toolbox.googleapps.com/apps/dig/#A/${enc(v)}`,
  },
  {
    id: 'mxtoolbox', name: 'MxToolbox', category: 'domain', accepts: ['domain'],
    description: 'Mail server and email-spoofing (SPF/DMARC) checks.',
    build: (v) => `https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${enc(v)}&run=toolpage`,
  },
  {
    id: 'wayback', name: 'Wayback Machine', category: 'domain', accepts: ['domain'],
    description: 'What the site looked like over time — new or changed sites stand out.',
    build: (v) => `https://web.archive.org/web/*/${enc(v)}`,
  },
  // IP addresses
  {
    id: 'abuseipdb', name: 'AbuseIPDB', category: 'ip', accepts: ['ip'],
    description: 'Community reports of attacks from this address.',
    build: (v) => `https://www.abuseipdb.com/check/${enc(v)}`,
  },
  {
    id: 'shodan', name: 'Shodan', category: 'ip', accepts: ['ip'],
    description: 'Open ports and services on this server.',
    build: (v) => `https://www.shodan.io/host/${enc(v)}`,
  },
  // Files (by hash)
  {
    id: 'malwarebazaar', name: 'MalwareBazaar', category: 'file', accepts: ['hash'],
    description: 'abuse.ch database of known malware samples.',
    build: (v) => `https://bazaar.abuse.ch/browse.php?search=${enc(`${hashAlgorithm(v)}:${v}`)}`,
  },
  {
    id: 'hybridanalysis', name: 'Hybrid Analysis', category: 'file', accepts: ['hash'],
    description: 'Sandbox reports showing what the file does when run.',
    build: (v) => `https://www.hybrid-analysis.com/search?query=${enc(v)}`,
  },
  // Accounts
  {
    id: 'hibp', name: 'Have I Been Pwned', category: 'account', accepts: ['email'],
    description: 'Whether this email appears in known data breaches.',
    note: 'Opens the site; enter the email there. It is not sent from here.',
    build: () => 'https://haveibeenpwned.com/',
  },
];

/** Tools that don't take an input (uploads, account checkups). */
export const SELF_SERVICE_TOOLS = [
  { id: 'vt-upload', name: 'Upload a file to VirusTotal', url: 'https://www.virustotal.com/gui/home/upload', description: 'Full scan of a file. Uploaded files are shared with security companies, so never upload private documents.' },
  { id: 'urlscan-submit', name: 'Scan a site live with urlscan.io', url: 'https://urlscan.io/', description: 'Loads the site in a sandbox and shows a screenshot. Choose "Private" if the address is sensitive.' },
  { id: 'hibp-passwords', name: 'Check a password for leaks', url: 'https://haveibeenpwned.com/Passwords', description: 'Uses k-anonymity: your password never leaves your browser in full.' },
  { id: 'google-checkup', name: 'Google Security Checkup', url: 'https://myaccount.google.com/security-checkup', description: 'Review sign-ins, devices and third-party access for your Google account.' },
  { id: 'eff-trackers', name: 'EFF Cover Your Tracks', url: 'https://coveryourtracks.eff.org/', description: 'See how well your browser resists tracking and fingerprinting.' },
];

// ---- Input detection -----------------------------------------------------------

/** Undo common "defanging": hxxp://evil[.]com, evil(.)com, user[@]mail.com. */
export function refang(input) {
  return String(input ?? '').trim()
    .replace(/^h[x*]{2}p(s?):\/\//i, 'http$1://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[@\]|\(@\)|\[at\]|\(at\)/gi, '@')
    .replace(/\[:\]\/\//g, '://');
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+$/i;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,253}$/;
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;

export function hashAlgorithm(hash) {
  return { 32: 'md5', 40: 'sha1', 64: 'sha256' }[String(hash).length] ?? null;
}

/**
 * @returns {{ type: 'url'|'domain'|'ip'|'hash'|'email'|null, value: string, domain?: string, label: string }}
 */
export function detectInput(raw) {
  const v = refang(raw);
  if (!v) return { type: null, value: '', label: '' };
  if (HASH.test(v)) return { type: 'hash', value: v.toLowerCase(), label: `${hashAlgorithm(v).toUpperCase()} file hash` };
  if (IPV4.test(v) || (v.includes(':') && IPV6.test(v) && v.split(':').length >= 3)) return { type: 'ip', value: v.toLowerCase(), label: 'IP address' };
  if (EMAIL.test(v) && !/^https?:/i.test(v)) {
    const domain = v.split('@').pop().toLowerCase();
    if (DOMAIN.test(domain)) return { type: 'email', value: v, domain, label: 'Email address' };
  }
  if (/^https?:\/\//i.test(v)) {
    try {
      const u = new URL(v);
      const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      return { type: 'url', value: u.href, domain: host, label: 'Web address' };
    } catch { /* fall through */ }
  }
  const bare = v.toLowerCase().replace(/\.$/, '');
  if (DOMAIN.test(bare)) return { type: 'domain', value: bare, domain: bare, label: 'Domain' };
  // "example.com/path" without a scheme
  if (/^[a-z0-9.-]+\.[a-z]{2,63}[/?#]/i.test(v)) return detectInput(`https://${v}`);
  return { type: null, value: v, label: 'Not recognised' };
}

/**
 * Build lookup links for a detected input.
 * For web addresses, only the domain is shared unless `shareFullUrl` is true.
 * @returns {Array<{ category, title, links: Array<{ id, name, description, note?, url, shares, sharesWith }> }>}
 */
export function buildLookups(detected, { shareFullUrl = false } = {}) {
  if (!detected?.type) return [];
  const links = [];
  for (const s of SERVICES) {
    let type = detected.type;
    let value = detected.value;
    if (type === 'url' && !(shareFullUrl && s.accepts.includes('url'))) {
      // Fall back to the domain (or IP, v4 or v6) part of the address.
      type = detectInput(detected.domain).type === 'ip' ? 'ip' : 'domain';
      value = detected.domain;
    }
    if (type === 'email') { type = 'email'; value = detected.value; }
    if (!s.accepts.includes(type)) continue;
    const url = s.build(value, type);
    if (!/^https:\/\//.test(url)) continue; // never produce anything but https links
    links.push({
      id: s.id, name: s.name, description: s.description, note: s.note, url, category: s.category,
      shares: type === 'email' ? null : value, sharesWith: new URL(url).hostname,
    });
  }
  return Object.keys(CATEGORIES)
    .map((category) => ({ category, ...CATEGORIES[category], links: links.filter((l) => l.category === category) }))
    .filter((g) => g.links.length);
}

/** A short list of the most useful lookups for a site, used in the popup. */
export function quickLookups(host) {
  const d = detectInput(host);
  const wanted = ['virustotal', 'safebrowsing', 'ssllabs', 'icann'];
  return buildLookups(d).flatMap((g) => g.links).filter((l) => wanted.includes(l.id))
    .sort((a, b) => wanted.indexOf(a.id) - wanted.indexOf(b.id));
}

/** Path of the toolkit page, prefilled with a value. */
export const toolkitPath = (value = '') => `src/toolkit/toolkit.html${value ? `?q=${enc(String(value).slice(0, 2000))}` : ''}`;
