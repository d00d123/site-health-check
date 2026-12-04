// Isolated-world content script (document_start): content-based brand impersonation.
// Spots pages that *look like* a well-known brand's sign-in page (title, logo,
// headings, hot-linked brand images) and ask for a password, code, card or
// wallet phrase, while not being on that brand's own domains.
//
// It collects a few short, brand-related signals (no page text dumps, < 2 KB),
// scores them, sends them to the background as { type: 'guard', kind: 'brand', data },
// and shows a banner on high confidence. The report re-scores the same signals
// with src/lib/brand-signals.js; both use the scoring core in brand-core.js.
//
// Local pages (localhost, 127.x, *.test …) are skipped, except a page that opts
// in with <meta name="shc-demo" content="brand-test"> (used by a local demo page).
// That flag is only honoured on local hosts, so it changes nothing for real sites.
(() => {
  const { cleanSignals, brandRelevant, brandAssetHost, scoreCore } = globalThis.__shcBrandCore;

  // ---- Small domain helpers (shared.js runs first; domain.js can't be imported here)
  const { regDomain } = globalThis.__shcShared;
  const isLocal = (host) => host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.test') ||
    /^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) || host === '[::1]';
  const score = (signals, url) => scoreCore(signals, url, { registrableDomain: regDomain, isLocalHost: isLocal });

  if (typeof window === 'undefined') { globalThis.__shcBrandHelpers = { score, regDomain, isLocal, cleanSignals }; return; } // Node tests

  // ---- Everything below runs in the page ---------------------------------------
  if (window.__shcBrandLoaded) return;
  window.__shcBrandLoaded = true;
  try { if (window.top !== window) return; } catch { return; }
  if (!/^https?:$/.test(location.protocol)) return;

  const DEMO_SELECTOR = 'meta[name="shc-demo"][content="brand-test"]';
  const MAX_SCANS = 12; // DOMContentLoaded + load + a few late password fields
  const OBSERVE_MS = 60_000;

  const settings = { brandGuard: true };
  let ready = false, timer = 0, scans = 0, lastSent = null;

  const send = (msg) => {
    try { chrome.runtime.sendMessage(msg).catch(() => {}); } catch { /* extension reloaded */ }
  };
  function report(data) {
    const json = JSON.stringify(data);
    if (json === lastSent) return;
    lastSent = json;
    send({ type: 'guard', kind: 'brand', data });
  }

  chrome.storage.local.get(settings)
    .then((v) => { settings.brandGuard = v.brandGuard !== false; })
    .catch(() => {})
    .finally(() => { ready = true; schedule(0); });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !changes.brandGuard) return;
    settings.brandGuard = changes.brandGuard.newValue !== false;
    if (!settings.brandGuard) report(null);
    else { scans = Math.min(scans, MAX_SCANS - 1); schedule(0); }
  });

  function schedule(delay) {
    if (!ready || !settings.brandGuard || scans >= MAX_SCANS || document.readyState === 'loading') return;
    clearTimeout(timer);
    timer = setTimeout(run, delay);
  }

  function run() {
    if (!settings.brandGuard || scans >= MAX_SCANS) return;
    scans++;
    try { scan(); } catch { /* never break the page */ }
  }

  // ---- Signal collection ---------------------------------------------------------
  const squash = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();

  function parseUrl(u) {
    try {
      const url = new URL(u, location.href);
      return /^https?:$/.test(url.protocol) ? url : null;
    } catch { return null; }
  }

  /** "https://cdn.example/img/PayPal_logo-2x.svg" -> "PayPal logo 2x" */
  function fileWords(u) {
    const url = parseUrl(u);
    if (!url) return '';
    let f = url.pathname.split('/').pop() || '';
    try { f = decodeURIComponent(f); } catch { /* keep as is */ }
    return f.replace(/\.[a-z0-9]{2,5}$/i, '').replace(/[-_.+]+/g, ' ').slice(0, 80);
  }

  const OTP_RE = /\b(?:otp|one ?time|verification ?code|2fa|mfa|sms ?code|passcode|auth(?:entication)? ?code|security ?code)\b/;
  const CARD_RE = /\b(?:card ?num(?:ber)?|cc ?num(?:ber)?|cardnumber|ccnum|cvv2?|cvc|csc|card ?expir\w*|exp(?:iry|iration)? ?date)\b/;
  const SEED_RE = /\b(?:seed|recovery ?phrase|secret ?(?:recovery )?phrase|mnemonic|private ?key|(?:12|24) ?word)\b/;
  const LOGO_HINT_RE = /logo|brand/i;

  function credentialKind(el) {
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (el.tagName === 'INPUT' && type === 'password') return 'password';
    if (el.tagName === 'INPUT' && /^(?:hidden|submit|button|checkbox|radio|image|file|reset|range|color)$/.test(type)) return null;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac.includes('one-time-code')) return 'otp';
    if (/\bcc-(?:number|csc|exp)/.test(ac)) return 'card';
    const desc = squash([el.getAttribute('name'), el.id, el.getAttribute('placeholder'), el.getAttribute('aria-label')].join(' '))
      .replace(/[-_]+/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
    if (SEED_RE.test(desc)) return 'seed';
    if (CARD_RE.test(desc)) return 'card';
    if (OTP_RE.test(desc)) return 'otp';
    return null;
  }

  function scan() {
    const doc = document;
    const demo = !!doc.querySelector(DEMO_SELECTOR);
    if (isLocal(location.hostname) && !demo) return;

    const s = {
      v: 1, title: '', site: '', headings: [], buttons: [], logos: [], copyright: '',
      password: 0, otp: 0, card: 0, seed: 0, formHosts: [], php: false, assetHosts: [],
    };
    if (demo) s.demo = true;
    const add = (list, text, n, max) => {
      const t = squash(text).slice(0, max);
      if (t && list.length < n && !list.includes(t) && brandRelevant(t)) list.push(t);
    };

    // Credential fields and where their forms post.
    for (const el of [...doc.querySelectorAll('input, textarea')].slice(0, 300)) {
      const kind = credentialKind(el);
      if (!kind) continue;
      s[kind]++;
      const form = el.form;
      if (!form) continue;
      const url = parseUrl(form.getAttribute('action') || location.href); // getAttribute: avoids DOM clobbering
      if (!url) continue;
      if (/\.php$/i.test(url.pathname)) s.php = true;
      const h = url.hostname.toLowerCase();
      if (s.formHosts.length < 4 && !s.formHosts.includes(h)) s.formHosts.push(h);
    }

    const title = squash(doc.title).slice(0, 120);
    if (brandRelevant(title)) s.title = title;
    const metas = ['og:site_name', 'application-name', 'apple-mobile-web-app-title']
      .map((n) => squash(doc.querySelector(`meta[property="${n}"], meta[name="${n}"]`)?.getAttribute('content')))
      .filter(Boolean);
    s.site = [...new Set(metas)].join(' | ').slice(0, 100);

    for (const el of [...doc.querySelectorAll('h1, h2, h3, legend, [role="heading"]')].slice(0, 30)) add(s.headings, el.textContent, 6, 100);
    for (const el of [...doc.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]')].slice(0, 40)) {
      add(s.buttons, el.tagName === 'INPUT' ? el.value : (el.textContent || el.getAttribute('aria-label')), 6, 60);
    }

    // Logos: images hinted as a logo, or near the top of the page (not footer social icons).
    let measured = 0;
    for (const el of [...doc.querySelectorAll('img, svg, [role="img"], input[type="image"]')].slice(0, 60)) {
      if (s.logos.length >= 6) break;
      const src = el.getAttribute('src') || '';
      const label = squash([el.getAttribute('alt'), el.getAttribute('aria-label'), el.getAttribute('title'),
        el.tagName.toLowerCase() === 'svg' ? el.querySelector('title')?.textContent : ''].join(' '));
      const hinted = LOGO_HINT_RE.test(`${el.getAttribute('class') || ''} ${el.id} ${label} ${src.slice(0, 200)}`);
      if (!hinted) {
        if (measured++ >= 25 || el.closest('footer')) continue;
        const r = el.getBoundingClientRect();
        if (!(r.top + window.scrollY < 400 && r.width >= 24)) continue;
      }
      add(s.logos, label, 6, 80);
      add(s.logos, fileWords(src), 6, 80);
    }
    for (const el of doc.querySelectorAll('link[rel~="icon"], link[rel="apple-touch-icon"]')) add(s.logos, fileWords(el.getAttribute('href')), 6, 80);

    // Copyright line.
    const footers = [...doc.querySelectorAll('footer, [class*="footer" i], [id*="footer" i], [class*="copyright" i]')].slice(0, 5);
    // Walk text nodes only as far as needed: textContent of a big page (inline JSON, scripts) can be megabytes.
    const TXT = NodeFilter.SHOW_TEXT | NodeFilter.SHOW_CDATA_SECTION;
    const textHead = (node, n) => { const w = doc.createTreeWalker(node, TXT); let s = ''; for (let t = w.nextNode(); t && s.length < n; t = w.nextNode()) s += t.data; return s.slice(0, n); };
    const textTail = (node, n) => { const w = doc.createTreeWalker(node, TXT); const p = []; let len = 0; for (let t = w.lastChild(); t && len < n; t = w.previousNode()) { p.push(t.data); len += t.data.length; } return p.reverse().join('').slice(-n); };
    const footText = footers.map((f) => textHead(f, 3000)).join(' \n ') || (doc.body ? textTail(doc.body, 4000) : '');
    const cm = footText.match(/(?:©|\(c\)|copyright)[^\n©]{0,100}/i);
    if (cm && brandRelevant(cm[0])) s.copyright = squash(cm[0]).slice(0, 100);

    // Images, icons and stylesheets loaded straight from a brand's own CDN.
    for (const el of [...doc.querySelectorAll('img[src], input[type="image"][src], link[href][rel~="icon"], link[href][rel="apple-touch-icon"], link[href][rel="stylesheet"]')].slice(0, 300)) {
      const url = parseUrl(el.getAttribute('src') || el.getAttribute('href'));
      const h = url?.hostname.toLowerCase();
      if (h && s.assetHosts.length < 8 && !s.assetHosts.includes(h) && brandAssetHost(h)) s.assetHosts.push(h);
    }

    // Stay well under the background's 4 KB limit.
    for (const k of ['buttons', 'headings', 'logos']) while (JSON.stringify(s).length > 1900 && s[k].length) s[k].pop();

    report(s);
    const r = score(s, location.href);
    if (r.confidence === 'high') showBanner(r);
  }

  function showBanner(r) {
    const ui = globalThis.__shcUI;
    if (!ui) return;
    ui.banner(`brand:${r.brandId}`, 'fail', `This page is pretending to be ${r.brand}`, [
      { text: `It looks like a ${r.brand} sign-in page, but you're on ${location.hostname}, which ${r.brand} doesn't own.` },
      { label: `The real ${r.brand} site`, value: r.official },
      { text: `Don't enter your password, codes or card details here. To sign in, type ${r.official} into the address bar yourself or use the official app.` },
    ]);
  }

  // ---- When to scan ----------------------------------------------------------------
  // After DOMContentLoaded, again ~2 s after load, and when a password field shows up later.
  let pwCount = -1, observer = null, checkPending = false;
  function startObserver() {
    if (observer || typeof MutationObserver !== 'function') return;
    observer = new MutationObserver(() => {
      if (checkPending) return;
      checkPending = true;
      setTimeout(() => {
        checkPending = false;
        if (scans >= MAX_SCANS) { observer?.disconnect(); return; }
        const n = document.querySelectorAll('input[type="password"]').length;
        if (n !== pwCount) { pwCount = n; schedule(300); }
      }, 1000);
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
    setTimeout(() => observer?.disconnect(), OBSERVE_MS);
  }

  function onReady() {
    pwCount = document.querySelectorAll('input[type="password"]').length;
    schedule(0);
    startObserver();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', onReady, { once: true });
  else onReady();
  if (document.readyState === 'complete') schedule(2000);
  else window.addEventListener('load', () => setTimeout(() => schedule(0), 2000), { once: true });
})();
