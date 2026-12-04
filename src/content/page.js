// Isolated-world content script. Four jobs:
//  1. Forward library reports from libs-main.js (MAIN world) to the background.
//  2. Scan the DOM for forms, links, mixed content, leaked secrets and CDN scripts.
//  3. Show a warning tooltip when the user hovers a risky link.
//  4. Warn when the user focuses a password field on a risky page.
// Content scripts can't use ES module imports, so a few small helpers are duplicated here.
(() => {
  const { IP_RE, regDomain } = globalThis.__shcShared; // from shared.js
  if (window.__shcPageLoaded) return;
  window.__shcPageLoaded = true;

  const SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly',
    'shorturl.at', 'rb.gy', 'tiny.cc', 'bl.ink', 'lnkd.in', 's.id', 't.ly', 'v.gd', 'surl.li', 'shorturl.asia',
  ]);
  const FILE_EXT = new Set(['html', 'htm', 'php', 'asp', 'aspx', 'jsp', 'js', 'css', 'json', 'xml', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'txt', 'md', 'exe', 'dmg', 'doc', 'docx', 'csv']);
  const CDN_HOSTS = new Set([
    'cdn.jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com', 'code.jquery.com', 'ajax.googleapis.com',
    'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com', 'cdn.skypack.dev', 'esm.sh',
  ]);
  // [label, pattern, isPublic]. Only a 4-character preview of a match ever leaves this script.
  const SECRET_PATTERNS = [
    ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ['GitHub token', /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g],
    ['Stripe secret key', /\b[rs]k_live_[0-9A-Za-z]{20,}\b/g],
    ['Slack token', /\bxox[abprs]-[0-9A-Za-z-]{10,}/g],
    ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
    ['OpenAI API key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{10,}T3BlbkFJ[A-Za-z0-9_-]{10,}/g],
    ['Private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g],
    ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/g, true],
  ];
  const isLocalPage = /^(localhost|127\.|\[::1\])|\.localhost$|\.test$/.test(location.hostname);

  const settings = { linkInspector: true, formWatcher: true };
  chrome.storage.local.get(settings).then((v) => Object.assign(settings, v)).catch(() => {});
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    for (const k of Object.keys(settings)) if (changes[k]) settings[k] = changes[k].newValue;
    if (!settings.linkInspector && !settings.formWatcher) hideTip();
  });

  const send = (msg) => {
    try { chrome.runtime.sendMessage(msg).catch(() => {}); } catch { /* extension reloaded */ }
  };


  // If link text itself looks like a domain/URL ("paypal.com", "https://x.y/z"), return that domain.
  function textDomain(text) {
    const t = text.trim();
    if (!t || t.length > 200 || /\s/.test(t)) return null;
    const m = /^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+([a-z]{2,24}))(?:[/:?#]|$)/i.exec(t);
    if (!m || FILE_EXT.has(m[2].toLowerCase())) return null;
    // "cs.CR", "math.AG": labels, not addresses. Real ones are paypal.com, PayPal.com or PAYPAL.COM.
    if (!/^https?:\/\//i.test(t) && /[A-Z]/.test(m[2]) && t !== t.toUpperCase()) return null;
    return m[1].toLowerCase().replace(/^www\./, '');
  }

  // ---- 1. Bridge from the MAIN world -----------------------------------------
  // The page itself could post these too; that can only change its own grade.
  window.addEventListener('message', (e) => {
    if (e.source !== window || !e.data) return;
    if (e.data.__siteHealthCheck === 'libs' && Array.isArray(e.data.libs)) {
      send({ type: 'libs', libs: e.data.libs.slice(0, 20).map((l) => ({ name: String(l?.name), version: String(l?.version) })) });
    }
  });

  // ---- 2. Page scan ---------------------------------------------------------
  // A link whose text names another site isn't misleading when it stays on the
  // page's own site (coursera.org's "deeplearning.ai" page, Wikipedia's article
  // about a site), or goes through the site's own redirector (youtube.com/redirect?q=…)
  // or shortener (t.co on X) to the address the text shows. A link on the own site
  // that forwards anywhere else (?url=https://evil.example) is still flagged, and a
  // decoy (?ref=https://paypal.com&url=https://evil.example) doesn't hide the real target.
  const OWN_SHORTENERS = { 't.co': ['x.com', 'twitter.com'], 'lnkd.in': ['linkedin.com'], 'youtu.be': ['youtube.com'] };
  function ownRedirect(url, host, td) {
    const pageReg = regDomain(location.hostname);
    if ((OWN_SHORTENERS[host] ?? []).includes(pageReg)) return true;
    if (regDomain(host) !== pageReg) return false;
    // Every web address in the query must be on the shown site, so a decoy
    // (?ref=https://paypal.com&url=https://evil.example) doesn't hide the real target.
    const want = regDomain(td);
    for (const v of url.searchParams.values()) {
      let u;
      try { u = new URL(v); } catch { continue; }
      if (!/^https?:$/.test(u.protocol)) continue;
      if (regDomain(u.hostname) !== want) return false;
    }
    return true;
  }

  function inspectLink(a) {
    const raw = (a.getAttribute('href') || '').trim();
    let url;
    try { url = new URL(raw, location.href); } catch { return null; }
    const warnings = [];
    const add = (level, code, text, extra) => warnings.push({ level, code, text, ...extra });

    if (url.protocol === 'javascript:') { add('info', 'javascript', 'Runs JavaScript instead of opening a page'); return { url, warnings }; }
    if (url.protocol === 'data:') { add('fail', 'data', 'Opens an embedded data: document, a common phishing trick'); return { url, warnings }; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return { url, warnings }; // mailto:, tel:, etc.

    const host = url.hostname.toLowerCase();
    if (url.username || url.password) add('fail', 'userinfo', `Uses an "@" trick. It really goes to ${host}`);
    if (location.protocol === 'https:' && url.protocol === 'http:') add('warn', 'http', 'Unencrypted (HTTP) destination');
    if (host.includes('xn--')) add('warn', 'punycode', 'Internationalized domain that may use lookalike characters');
    if (IP_RE.test(host)) add('warn', 'ip', 'Points to a raw IP address');
    if (SHORTENERS.has(host.replace(/^www\./, ''))) add('info', 'shortener', 'Shortened link that hides the real destination');
    const td = textDomain(a.textContent || '');
    if (td && regDomain(td) !== regDomain(host) && !ownRedirect(url, host, td)) {
      add('fail', 'mismatch', `Link text says ${td}, but it goes to ${host}`, { textDomain: td });
    }
    return { url, warnings };
  }

  function scanPage() {
    const isHttps = location.protocol === 'https:';
    const anchors = Array.from(document.querySelectorAll('a[href]')).slice(0, 3000);
    const links = { total: anchors.length, counts: {}, examples: {}, mismatched: [] };
    for (const a of anchors) {
      const r = inspectLink(a);
      if (!r) continue;
      for (const w of r.warnings) {
        links.counts[w.code] = (links.counts[w.code] || 0) + 1;
        if (!links.examples[w.code]) links.examples[w.code] = r.url.href.slice(0, 120);
        if (w.code === 'mismatch' && links.mismatched.length < 10) {
          links.mismatched.push({ text: w.textDomain, host: r.url.hostname });
        }
      }
    }

    const forms = Array.from(document.forms).slice(0, 50).map((f) => {
      let action;
      // getAttribute avoids DOM clobbering by an <input name="action">
      try { action = new URL(f.getAttribute('action') || location.href, location.href); } catch { action = new URL(location.href); }
      const httpAction = action.protocol === 'http:' || action.protocol === 'https:';
      return {
        actionHost: action.hostname,
        crossSite: httpAction && regDomain(action.hostname) !== regDomain(location.hostname),
        insecure: isHttps && action.protocol === 'http:',
        hasPassword: !!f.querySelector('input[type="password" i]'),
      };
    });

    const mixed = [];
    if (isHttps) {
      const els = document.querySelectorAll('script[src], iframe[src], img[src], audio[src], video[src], source[src], link[rel~="stylesheet"][href]');
      for (const el of els) {
        const attr = el.getAttribute('src') ?? el.getAttribute('href');
        try { if (new URL(attr, location.href).protocol === 'http:') mixed.push(new URL(attr, location.href).href.slice(0, 120)); } catch { /* ignore */ }
      }
    }

    return {
      passwordFields: document.querySelectorAll('input[type="password" i]').length,
      forms,
      mixedContent: { count: mixed.length, examples: mixed.slice(0, 3) },
      links,
      code: scanCode(),
    };
  }

  function scanCode() {
    // Leaked secrets in inline scripts (capped at ~500 KB of text).
    let text = '';
    for (const s of document.querySelectorAll('script:not([src])')) {
      text += `${s.textContent}\n`;
      if (text.length > 500_000) break;
    }
    const secrets = [];
    for (const [type, re, isPublic] of SECRET_PATTERNS) {
      re.lastIndex = 0;
      for (let m, n = 0; (m = re.exec(text)) && n < 5; n++) {
        secrets.push({ type, preview: `${m[0].slice(0, 4)}…`, public: !!isPublic });
      }
    }

    // Scripts from public CDNs should be pinned with Subresource Integrity.
    const cdn = [];
    for (const s of document.querySelectorAll('script[src]')) {
      try {
        const host = new URL(s.getAttribute('src'), location.href).hostname;
        if (CDN_HOSTS.has(host)) cdn.push({ host, sri: !!s.getAttribute('integrity') });
      } catch { /* ignore */ }
    }
    const missing = cdn.filter((s) => !s.sri);
    return {
      secrets: secrets.slice(0, 20),
      cdnScripts: cdn.length,
      missingSri: missing.length,
      sriExamples: [...new Set(missing.map((s) => s.host))].slice(0, 3),
    };
  }

  // Scan once, shortly after the page has loaded. Slow pages whose load event never
  // comes get scanned 4 s after their HTML is ready. The popup asks for a fresh
  // scan whenever it opens, so later changes are still picked up.
  let scanned = false;
  const runScan = () => {
    if (scanned) return;
    scanned = true;
    send({ type: 'page', data: scanPage() });
  };
  // Scan when the browser is idle after load (at most 1 s later), so it never competes with the page.
  const idleScan = () => (window.requestIdleCallback ? requestIdleCallback(runScan, { timeout: 1000 }) : setTimeout(runScan, 300));
  if (document.readyState === 'complete') idleScan();
  else window.addEventListener('load', idleScan, { once: true });
  const fallback = () => setTimeout(runScan, 4000);
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fallback, { once: true });
  else fallback();

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === 'scan') sendResponse(scanPage());
  });

  // ---- 3. Hover tooltip for risky links -------------------------------------
  // Drawing lives in src/content/ui.js (shared with guards.js).
  const ui = globalThis.__shcUI;
  const el = ui.el;
  const hideTip = ui.hideTip;
  let showTimer = 0;

  function linkTipNodes(result) {
    const dest = el('div', 'dest');
    const isWeb = result.url.protocol === 'http:' || result.url.protocol === 'https:';
    dest.append(el('span', 'k', 'Goes to'), el('span', 'v', isWeb ? result.url.hostname : result.url.protocol));
    const nodes = [dest];
    for (const w of result.warnings) {
      nodes.push(el('div', `w ${w.level}`, w.text));
      if (w.code !== 'shortener') continue;
      const btn = el('button', null, 'Reveal destination');
      btn.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        btn.disabled = true;
        btn.textContent = 'Checking…';
        chrome.runtime.sendMessage({ type: 'expandLink', url: result.url.href })
          .catch(() => ({ error: 'Extension unavailable' }))
          .then((r) => {
            const out = el('div', 'result');
            if (r?.finalUrl) out.append('→ ', el('span', 'v', r.finalUrl));
            else out.textContent = r?.error || 'Failed';
            btn.replaceWith(out);
          });
      });
      nodes.push(btn);
    }
    return nodes;
  }

  document.addEventListener('mouseover', (e) => {
    if (!settings.linkInspector) return;
    const a = e.target instanceof Element ? e.target.closest('a[href]') : null;
    if (!a) return;
    if (ui.isShowingFor(a)) { ui.cancelHide(); return; } // moved back onto the same link
    clearTimeout(showTimer);
    showTimer = setTimeout(() => {
      if (!a.isConnected || !a.matches(':hover')) return;
      const r = inspectLink(a);
      // Skip low-signal links (e.g. plain javascript: handlers); always show shorteners so they can be revealed.
      if (!r || !r.warnings.some((w) => w.level !== 'info' || w.code === 'shortener')) return;
      ui.showTip(a, { nodes: linkTipNodes(r) });
    }, 300);
  }, true);

  document.addEventListener('mouseout', (e) => {
    const a = e.target instanceof Element ? e.target.closest('a[href]') : null;
    if (!a || a.contains(e.relatedTarget)) return;
    clearTimeout(showTimer);
    if (ui.isShowingFor(a)) ui.scheduleHide();
  }, true);

  window.addEventListener('scroll', () => clearTimeout(showTimer), { passive: true, capture: true });

  // ---- 4. Password field watcher --------------------------------------------
  let verdict = null; // Promise<{ fails: string[] }> from the background (lookalike-domain checks)
  const warnedFields = new WeakSet();

  function passwordRisks(input) {
    const risks = [];
    if (location.protocol === 'http:' && !isLocalPage) {
      risks.push({ level: 'fail', text: 'This page is not encrypted. Anyone on the network could read your password.' });
    }
    const form = input.form;
    if (form) {
      let action;
      try { action = new URL(form.getAttribute('action') || location.href, location.href); } catch { action = null; }
      if (action && location.protocol === 'https:' && action.protocol === 'http:') {
        risks.push({ level: 'fail', text: 'This form sends your password over an unencrypted (http://) connection.' });
      }
      if (action && /^https?:$/.test(action.protocol) && regDomain(action.hostname) !== regDomain(location.hostname)) {
        risks.push({ level: 'warn', text: `This form sends your password to ${action.hostname}, not ${location.hostname}.` });
      }
    }
    return risks;
  }

  document.addEventListener('focusin', async (e) => {
    const input = e.target;
    if (!settings.formWatcher || !(input instanceof HTMLInputElement) || input.type.toLowerCase() !== 'password') return;
    if (warnedFields.has(input)) return;
    warnedFields.add(input); // warn once per field, not on every focus

    const risks = passwordRisks(input);
    verdict ??= chrome.runtime.sendMessage({ type: 'domainVerdict' }).catch(() => null);
    const v = await verdict;
    for (const text of v?.fails ?? []) risks.unshift({ level: 'fail', text });
    if (!risks.length || document.activeElement !== input) return;

    clearTimeout(showTimer);
    ui.showTip(input, { title: 'Think before you type your password', items: risks, dismiss: true });
  }, true);
})();
