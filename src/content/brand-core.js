// Brand-impersonation scoring core, shared by the in-page check (src/content/brand.js)
// and the report (src/lib/brand-signals.js), so the banner and the report always agree.
// A plain script, not a module: content scripts load it from manifest.json (before
// brand.js), and brand-signals.js imports it for its side effect. Either way it sets
// globalThis.__shcBrandCore. Pure functions, no browser APIs.
(() => {
  if (globalThis.__shcBrandCore) return;
  const BRAND_TABLE = [
    { key: 'paypal', name: 'PayPal', official: 'paypal.com', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com', 'paypal-community.com', 'braintreegateway.com'], cdn: ['paypalobjects.com'], re: /\bpaypal\b/ },
    {
      key: 'microsoft', name: 'Microsoft', official: 'microsoft.com',
      domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'office365.com', 'microsoft365.com', 'outlook.com', 'hotmail.com', 'onedrive.com', 'azure.com', 'msn.com', 'skype.com', 'bing.com', 'xbox.com', 'windows.com', 'msauth.net', 'msftauth.net', 'msauthimages.net', 'microsoftonline-p.com', 'office.net'],
      cdn: ['msauth.net', 'msftauth.net', 'msauthimages.net', 'microsoftonline-p.com', 'microsoftonline.com', 'office.net'],
      re: /\b(?:microsoft|office ?365|microsoft ?365|outlook\.com|outlook web|hotmail|onedrive|sharepoint|windows live)\b/, weak: /\boutlook\b/,
    },
    { key: 'apple', name: 'Apple', official: 'apple.com', domains: ['apple.com', 'icloud.com', 'cdn-apple.com', 'mzstatic.com', 'apple-cloudkit.com'], cdn: ['cdn-apple.com', 'apple.com', 'icloud.com'], re: /\b(?:apple ?id|icloud|apple account|apple (?:sign ?in|log ?in))\b/, weak: /\bapple\b/ },
    { key: 'google', name: 'Google', official: 'google.com', domains: ['google.com', 'gmail.com', 'gstatic.com', 'googleapis.com', 'youtube.com', 'withgoogle.com'], domainRe: /^google\.(?:com?\.)?[a-z]{2,3}$/, cdn: [], re: /\b(?:google|gmail)\b/ },
    { key: 'netflix', name: 'Netflix', official: 'netflix.com', domains: ['netflix.com', 'netflix.net', 'nflxext.com', 'nflximg.net', 'nflxso.net', 'nflxvideo.net'], cdn: ['nflxext.com', 'nflximg.net', 'nflxso.net'], re: /\bnetflix\b/ },
    { key: 'amazon', name: 'Amazon', official: 'amazon.com', domains: ['amazon.com', 'media-amazon.com', 'ssl-images-amazon.com', 'amazon.dev', 'a2z.com'], domainRe: /^amazon\.(?:com?\.)?[a-z]{2,3}$/, cdn: ['media-amazon.com', 'ssl-images-amazon.com'], re: /\bamazon\b/ },
    { key: 'chase', name: 'Chase', official: 'chase.com', domains: ['chase.com', 'chasecdn.com', 'jpmorganchase.com', 'jpmorgan.com'], cdn: ['chasecdn.com'], re: /\b(?:jp ?morgan chase|chase (?:bank|online|mobile|sign ?in|log ?in|account|sapphire|freedom))\b/, weak: /\bchase\b/ },
    { key: 'bofa', name: 'Bank of America', official: 'bankofamerica.com', domains: ['bankofamerica.com', 'bofa.com', 'bac-assets.com'], cdn: ['bac-assets.com'], re: /\b(?:bank of america|bofa)\b/ },
    { key: 'wellsfargo', name: 'Wells Fargo', official: 'wellsfargo.com', domains: ['wellsfargo.com', 'wf.com', 'wellsfargomedia.com'], cdn: ['wellsfargomedia.com'], re: /\bwells ?fargo\b/ },
    { key: 'coinbase', name: 'Coinbase', official: 'coinbase.com', domains: ['coinbase.com', 'cbhq.net'], cdn: ['cbhq.net'], re: /\bcoinbase\b/ },
    { key: 'binance', name: 'Binance', official: 'binance.com', domains: ['binance.com', 'bnbstatic.com'], cdn: ['bnbstatic.com'], re: /\bbinance\b/ },
    { key: 'metamask', name: 'MetaMask', official: 'metamask.io', domains: ['metamask.io'], cdn: [], re: /\bmeta ?mask\b/ },
    { key: 'docusign', name: 'DocuSign', official: 'docusign.com', domains: ['docusign.com', 'docusign.net'], cdn: ['docusign.net'], re: /\bdocu ?sign\b/ },
    { key: 'dropbox', name: 'Dropbox', official: 'dropbox.com', domains: ['dropbox.com', 'dropboxstatic.com'], cdn: ['dropboxstatic.com'], re: /\bdropbox\b/ },
    { key: 'adobe', name: 'Adobe', official: 'adobe.com', domains: ['adobe.com', 'adobelogin.com', 'adobe.io'], cdn: [], re: /\badobe\b/ },
    { key: 'steam', name: 'Steam', official: 'steampowered.com', domains: ['steampowered.com', 'steamcommunity.com', 'steamstatic.com', 'steamgames.com'], cdn: ['steamstatic.com'], re: /\bsteam ?(?:community|powered|guard|account|sign ?in|log ?in)\b/, weak: /\bsteam\b/ },
    { key: 'discord', name: 'Discord', official: 'discord.com', domains: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media'], cdn: ['discordapp.com', 'discordapp.net'], re: /\bdiscord\b/ },
    { key: 'facebook', name: 'Facebook', official: 'facebook.com', domains: ['facebook.com', 'fb.com', 'fbcdn.net', 'messenger.com', 'meta.com'], cdn: ['fbcdn.net'], re: /\bfacebook\b/ },
    { key: 'instagram', name: 'Instagram', official: 'instagram.com', domains: ['instagram.com', 'cdninstagram.com', 'facebook.com', 'meta.com'], cdn: ['cdninstagram.com'], re: /\binstagram\b/ },
    { key: 'linkedin', name: 'LinkedIn', official: 'linkedin.com', domains: ['linkedin.com', 'licdn.com'], cdn: ['licdn.com'], re: /\blinkedin\b/ },
    { key: 'yahoo', name: 'Yahoo', official: 'yahoo.com', domains: ['yahoo.com', 'yimg.com', 'yahoo.co.jp', 'aol.com'], cdn: ['yimg.com'], re: /\byahoo\b/ },
    { key: 'usps', name: 'USPS', official: 'usps.com', domains: ['usps.com'], cdn: [], re: /\b(?:usps|united states postal service)\b/ },
    { key: 'fedex', name: 'FedEx', official: 'fedex.com', domains: ['fedex.com'], cdn: [], re: /\bfed ?ex\b/ },
    { key: 'dhl', name: 'DHL', official: 'dhl.com', domains: ['dhl.com', 'dhl.de'], cdn: [], re: /\bdhl\b/ },
  ];

  // Identity providers and bank-link services that legitimately show other
  // companies' names on a sign-in page. Never flagged.
  const IDP_HOSTS = [
    'okta.com', 'oktapreview.com', 'okta-emea.com', 'auth0.com', 'onelogin.com', 'duosecurity.com',
    'pingidentity.com', 'pingone.com', 'pingone.eu', 'b2clogin.com', 'ciamlogin.com', 'jumpcloud.com',
    'cloudflareaccess.com', 'amazoncognito.com', 'login.gov', 'id.me', 'plaid.com', 'yodlee.com',
    'login.microsoftonline.com', 'login.live.com', 'accounts.google.com', 'appleid.apple.com', 'idmsa.apple.com',
  ];

  // Where a mention appears, and how much it says about the page's identity.
  const LOCATION_WEIGHT = { title: 3, site: 3, logo: 3, heading: 2, button: 1, copyright: 2 };
  const LOCATION_CAP = { heading: 2, button: 2, logo: 2 }; // how many entries of a list can count
  const IDENTITY_LOCATIONS = new Set(['title', 'site', 'logo', 'heading', 'copyright']);
  const LIMITS = { title: 120, site: 100, headings: [6, 100], buttons: [6, 60], logos: [6, 80], copyright: 100, formHosts: 4, assetHosts: 8 };

  const CONFUSE = { 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ӏ': 'l', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ο': 'o', 'α': 'a', 'ρ': 'p', 'ν': 'v' };
  // "Sign in with Google", "Pay with PayPal", "Follow us on Instagram": another site using the brand as a service.
  const SSO_BEFORE = /(?:\b(?:sign|log) ?(?:in|up|on)|\bcontinue|\bconnect|\bpay|\bcheck ?out|\blink|\bregister|\bjoin|\bauthenticate|\blogin|\bsignup|\bsync|\bimport|\bsave) (?:now )?(?:with|using|via|through|by) (?:your |an? )?$|\b(?:share|follow(?: us)?|like us|find us|join us|connect|watch) on (?:our )?$/;
  // "Netflix gift card", "Buy Amazon stock", "PayPal review": talking about the brand, not being it.
  const PRODUCT_BEFORE = /(?:\bbuy|\bbest|\bcheap|\breview of|\bhow to|\bnews|\bvs\.?|\bcompare|\balternatives? to|\bsell|\bfree|\bwin|\$ ?\d[\d.,]*|\bstock|\bshares of|\babout) (?:an? |the |your |\d+ )?$/;
  const PRODUCT_AFTER = /^(?:'s)? ?(?:e-?)?(?:gift ?cards?|gift|vouchers?|codes?|stock|shares|earnings|reviews?|deals?|prices?|pricing|promo|coupons?|sale|news|outage|alternatives?|vs\b|clone|templates?|ui kit|plugin|integration|subscriptions? (?:deals?|prices?|plans?)|card \$|\$|€|£)/;
  // "Sign in to your PayPal account", "Microsoft account | Sign in", "Verify your Apple ID".
  const LOGIN_BEFORE = /(?:\b(?:sign|log) ?(?:in|on)(?: to| into| at)?|\bverify|\bconfirm|\bupdate|\bunlock|\brestore|\breactivate|\bsecure|\bwelcome (?:back )?to|\baccess) (?:your |my )?$/;
  const LOGIN_AFTER = /^(?: (?:account|id|online|business|personal|banking|wallet))? ?(?:[-–|:·] ?)?(?:sign ?in|log ?in|login|logon|sign ?on|account|verification|security|password)\b/;
  const HOST_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;

  function normText(s, max) {
    let t = String(s ?? '').slice(0, max * 2).normalize('NFKD')
      .replace(/[̀-ͯ­​-‏⁠﻿]/g, '').toLowerCase();
    t = Array.from(t, (c) => CONFUSE[c] ?? c).join('');
    return t.replace(/\s+/g, ' ').trim().slice(0, max);
  }

  function onDomains(host, list, re) {
    host = String(host || '').toLowerCase().replace(/\.$/, '');
    if (list.some((d) => host === d || host.endsWith(`.${d}`))) return true;
    if (!re) return false;
    const parts = host.split('.');
    return re.test(parts.slice(-2).join('.')) || re.test(parts.slice(-3).join('.'));
  }

  /** Untrusted input → bounded, typed signals. Unknown fields are dropped. */
  function cleanSignals(raw) {
    const r = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    const str = (v, max) => (typeof v === 'string' ? normText(v, max) : '');
    const list = (v, [n, max]) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, n).map((x) => normText(x, max)).filter(Boolean) : []);
    const hosts = (v, n) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, n).map((x) => x.toLowerCase().slice(0, 253)).filter((x) => HOST_RE.test(x)) : []);
    const count = (v) => (Number.isFinite(v) && v > 0 ? Math.min(99, Math.floor(v)) : 0);
    return {
      title: str(r.title, LIMITS.title), site: str(r.site, LIMITS.site), copyright: str(r.copyright, LIMITS.copyright),
      headings: list(r.headings, LIMITS.headings), buttons: list(r.buttons, LIMITS.buttons), logos: list(r.logos, LIMITS.logos),
      password: count(r.password), otp: count(r.otp), card: count(r.card), seed: count(r.seed),
      formHosts: hosts(r.formHosts, LIMITS.formHosts), assetHosts: hosts(r.assetHosts, LIMITS.assetHosts),
      php: r.php === true, demo: r.demo === true,
    };
  }

  /** Does this text mention any brand (or a sign-in word)? Used to keep only useful strings. */
  function brandRelevant(text) {
    const t = normText(text, 200);
    return BRAND_TABLE.some((b) => b.re.test(t) || (b.weak && b.weak.test(t))) || /\b(?:sign ?in|log ?in|login|verify|password)\b/.test(t);
  }

  /** Registrable domains of brand CDNs among `hosts` (for the hot-link signal). */
  function brandAssetHost(host) {
    return BRAND_TABLE.some((b) => onDomains(host, b.cdn));
  }

  /** How one occurrence of a brand name is used: 'sso' | 'product' | 'login' | 'plain'. */
  function mentionKind(text, start, end) {
    const before = text.slice(Math.max(0, start - 50), start);
    const after = text.slice(end, end + 40);
    if (SSO_BEFORE.test(before)) return 'sso';
    if (PRODUCT_BEFORE.test(before) || PRODUCT_AFTER.test(after)) return 'product';
    if (LOGIN_BEFORE.test(before) || LOGIN_AFTER.test(after)) return 'login';
    return 'plain';
  }

  const KIND_RANK = { login: 3, plain: 2, product: 1, sso: 0 };

  /** Best use of `brand` in `text`: { kind, weak } or null. */
  function findMention(text, brand, loose) {
    let best = null;
    for (const [re, weak] of [[brand.re, false], [brand.weak, true]]) {
      if (!re || (best && !best.weak)) continue;
      const g = new RegExp(re.source, 'g');
      for (let m, n = 0; (m = g.exec(text)) && n < 5; n++) {
        const kind = mentionKind(text, m.index, m.index + m[0].length);
        if (!best || KIND_RANK[kind] > KIND_RANK[best.kind]) best = { kind, weak };
      }
      if (best) break;
    }
    // Logo file names like "paypallogo.svg" or "PayPal_Logo": match the bare id.
    if (!best && loose && brand.key.length >= 6 && !brand.weak && text.replace(/[^a-z]/g, '').includes(brand.key)) best = { kind: 'plain', weak: false };
    return best;
  }

  function scoreCore(raw, pageUrl, helpers) {
    const s = cleanSignals(raw);
    const out = { brand: null, brandId: null, official: null, score: 0, confidence: null, reasons: [], hotlink: false };
    let host = '';
    try { host = new URL(pageUrl).hostname.toLowerCase(); } catch { return out; }
    if (!host) return out;

    // Per-brand evidence.
    const evidence = BRAND_TABLE.map((brand) => {
      const e = { brand, score: 0, locations: new Set(), login: false, product: false, sso: false };
      const consider = (loc, text) => {
        const m = text && findMention(text, brand, loc === 'logo');
        if (!m) return false;
        if (m.kind === 'sso') { e.sso = true; return false; }
        if (m.kind === 'product') { e.product = true; return false; }
        // Ambiguous names ("chase", "outlook", "apple", "steam") count only when the page uses them as its own identity.
        if (m.weak && !(m.kind === 'login' && loc !== 'button') && !['title', 'site', 'logo'].includes(loc)) return false;
        let w = LOCATION_WEIGHT[loc] - (m.weak && m.kind !== 'login' ? 1 : 0);
        if (m.kind === 'login' && !e.login) { e.login = true; w += 2; }
        e.score += w;
        if (IDENTITY_LOCATIONS.has(loc)) e.locations.add(loc);
        return true;
      };
      consider('title', s.title);
      consider('site', s.site);
      consider('copyright', s.copyright);
      for (const loc of ['heading', 'button', 'logo']) {
        let used = 0;
        for (const t of s[`${loc}s`]) if (used < LOCATION_CAP[loc] && consider(loc, t)) used++;
      }
      e.hotlinkHost = s.assetHosts.find((h) => onDomains(h, brand.cdn)) || '';
      if (e.hotlinkHost) e.score += 4;
      return e;
    }).sort((a, b) => b.score - a.score);

    const top = evidence[0];
    const second = evidence[1];
    if (!top || top.score < 2) return out;
    const { brand } = top;
    out.brand = brand.name;
    out.brandId = brand.key;
    out.official = brand.official;

    // Hard stops: no credential field, the brand's own site, identity providers, local pages.
    const credential = s.password || s.otp || s.card || s.seed;
    if (onDomains(host, brand.domains, brand.domainRe)) { out.reasons.push(`This is ${brand.name}'s own site.`); return out; }
    if (onDomains(host, IDP_HOSTS)) { out.reasons.push('This is a known sign-in service that shows other companies\' names.'); return out; }
    if (helpers.isLocalHost(host) && !s.demo) { out.reasons.push('Local pages are not checked.'); return out; }
    if (!credential) { out.reasons.push('The page does not ask for a password, code or card.'); return out; }

    let score = top.score;
    const pageSite = helpers.registrableDomain(host);
    const thirdParty = s.formHosts.some((h) => helpers.registrableDomain(h) !== pageSite);
    if (thirdParty) score += 1;
    if (s.php) score += 1;
    if ([s.password, s.otp, s.card, s.seed].filter(Boolean).length >= 2) score += 1; // asks for several secrets at once
    // A page that names itself something else ("GiftHub") is less likely to be posing as the brand.
    if (s.site && !findMention(s.site, brand, false)) score -= 2;
    out.score = score;
    out.hotlink = !!top.hotlinkHost;

    const ids = top.locations.size;
    const dominant = ids >= 2 || ((top.login || top.hotlinkHost) && ids >= 1);
    const ambiguous = second && second.score >= 3 && second.score >= top.score - 1;
    if (dominant && score >= 6 && !ambiguous && (top.hotlinkHost || (top.login && score >= 8) || score >= 10)) out.confidence = 'high';
    else if (dominant && score >= 5) out.confidence = 'medium';
    else out.confidence = 'low';

    const R = out.reasons;
    if (top.locations.has('title') || top.locations.has('site')) R.push(`The page calls itself ${brand.name}.`);
    if (top.locations.has('logo')) R.push(`It shows the ${brand.name} logo.`);
    if (top.login) R.push(`It asks you to sign in to ${brand.name}.`);
    if (top.hotlinkHost) R.push(`It loads ${brand.name}'s own images from ${top.hotlinkHost}, a common trick of copied phishing pages.`);
    if (s.password) R.push('It has a password field.');
    if (s.otp) R.push('It asks for a one-time security code.');
    if (s.card) R.push('It asks for card details.');
    if (s.seed) R.push('It asks for a wallet recovery phrase.');
    if (thirdParty) R.push('It sends what you type to a different site.');
    R.push(`It is on ${host}, which ${brand.name} doesn't own. The real site is ${brand.official}.`);
    return out;
  }

  globalThis.__shcBrandCore = Object.freeze({ cleanSignals, brandRelevant, brandAssetHost, scoreCore });
})();
