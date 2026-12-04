// Isolated-world content script (document_start): in-page attack guards.
//  1. Hidden autofill fields: warns when you focus a form that also contains
//     hidden fields for personal details your browser might autofill.
//  2. Clipboard hijacking: judges clipboard writes reported by guards-main.js
//     (MAIN world) and warns about swapped crypto addresses and hidden commands.
//  3. Browser-in-the-browser: spots fake login "pop-ups" drawn inside the page.
//  4. Reverse tabnabbing: shows the banner when the background (src/features/tabnab.js)
//     says this tab changed site while you were away, and counts rel="opener" links.
// Findings go to the background as { type: 'guard', kind, data }. Only counts,
// labels and short previews leave this script, never form values or full clipboard text.
// Content scripts can't use ES module imports, so a few small helpers are duplicated here.
(() => {
  const { regDomain } = globalThis.__shcShared; // from shared.js
  // ---- Pure helpers (no DOM; exported for Node unit tests when there's no window) ----


  const normalize = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();

  // Crypto addresses. Solana-style base58 is too generic to find inside text,
  // so it only counts when the whole copied text is one address.
  const COIN_RES = [
    ['Bitcoin', /\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g],
    ['Ethereum', /\b0x[a-fA-F0-9]{40}\b/g],
    ['Litecoin', /\b(?:ltc1[ac-hj-np-z02-9]{11,71}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33})\b/g],
    ['Dogecoin', /\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b/g],
    ['Tron', /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g],
    ['Monero', /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/g],
  ];
  const SOLANA_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

  function findAddresses(text) {
    const s = String(text ?? '');
    const out = [];
    for (const [coin, re] of COIN_RES) {
      re.lastIndex = 0;
      for (let m, n = 0; (m = re.exec(s)) && n < 20; n++) out.push({ coin, value: m[0] });
    }
    const t = s.trim();
    if (!out.length && SOLANA_RE.test(t) && /\d/.test(t) && /[a-z]/.test(t) && /[A-Z]/.test(t)) out.push({ coin: 'Solana', value: t });
    return out;
  }

  // Commands that are dangerous to paste into a terminal or the Windows Run box.
  const COMMAND_RES = [
    /\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i,
    /\b(?:powershell|pwsh)(?:\.exe)?\b/i,
    /\b(?:iex|invoke-expression|invoke-webrequest|iwr|downloadstring|frombase64string|start-process)\b/i,
    /\bmshta(?:\.exe)?\b/i,
    /\bcmd(?:\.exe)?\s+\/[ck]\b/i,
    /\b(?:rundll32|regsvr32|certutil|bitsadmin|msiexec)(?:\.exe)?\b/i,
    /\bbase64\s+(?:-d|-D|--decode)\b/,
    /\b(?:bash|sh|zsh)\s+-c\s/,
    /\bosascript\s+-e\b/,
    /\bpython3?\s+-c\s/,
    /\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)/i,
    /(?:^|[\n;&|])\s*sudo\s+\S/,
  ];
  const SHELLISH_RE = /^\s*(?:\$\s*)?(?:sudo|git|npm|npx|yarn|pnpm|pip3?|curl|wget|brew|apt(?:-get)?|yum|dnf|docker|cd|ls|echo|python3?|node|bash|sh|make|go|cargo)\b/m;

  /** The line of `text` that contains a dangerous command, or null. */
  function findCommand(text) {
    const s = String(text ?? '');
    for (const re of COMMAND_RES) {
      const m = re.exec(s);
      if (!m) continue;
      const start = s.lastIndexOf('\n', m.index) + 1;
      const end = s.indexOf('\n', m.index + m[0].length);
      return s.slice(start, end < 0 ? undefined : end).replace(/^\s*[$>#]\s*/, '').trim() || m[0].trim();
    }
    return null;
  }

  // Zero-width, bidi-override and control characters (not tab/newline/CR).
  const HIDDEN_CHARS_RE = /[­᠎​-‏‪-‮⁠-⁤⁦-⁩﻿\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;
  const hiddenChars = (s) => new Set(String(s ?? '').match(HIDDEN_CHARS_RE) ?? []);
  const words = (s) => String(s ?? '').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];

  /** Short, visible-characters-only preview of clipboard text. */
  function preview(text, max = 80) {
    const s = String(text ?? '').replace(HIDDEN_CHARS_RE, '·').replace(/\r?\n/g, ' ⏎ ').replace(/\s+/g, ' ').trim();
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  }

  /**
   * Was this clipboard write an attack?
   * @param {object} e
   * @param {string} e.selection     what the user had selected ('' if none)
   * @param {string} e.written       what actually went on the clipboard
   * @param {boolean} e.programmatic true for "Copy" buttons / scripts (no user selection to compare)
   * @param {string} [e.hidden]      selected text the user couldn't see
   * @param {string} [e.pageText]    text visible on the page (for programmatic writes)
   * @returns {null | { kind: 'address-swap'|'pastejack'|'replaced'|'appended', coin?: string }}
   */
  function classifyClipboard({ selection = '', written = '', programmatic = false, hidden = '', pageText = '' }) {
    const sel = String(selection), out = String(written);
    if (!out.trim()) return null;

    if (!programmatic && sel.trim()) {
      const selAddr = findAddresses(sel);
      if (selAddr.length) {
        const swapped = findAddresses(out).find((a) => !selAddr.some((s) => s.value === a.value));
        if (swapped && !selAddr.some((s) => out.includes(s.value))) return { kind: 'address-swap', coin: swapped.coin };
      }
      const cmd = findCommand(out);
      if (cmd && !normalize(sel).includes(normalize(cmd))) return { kind: 'pastejack' };
      const selHidden = hiddenChars(sel);
      if ([...hiddenChars(out)].some((c) => !selHidden.has(c))) return { kind: 'pastejack' };
      if (hidden && (findCommand(hidden) || (/[\n;|&]/.test(hidden) && SHELLISH_RE.test(sel)))) return { kind: 'pastejack' };

      const a = normalize(sel), b = normalize(out);
      if (a === b) return null;
      if (b.includes(a)) return { kind: 'appended' };
      const sw = words(sel), ow = words(out);
      if (!sw.length) return { kind: 'replaced' };
      const oset = new Set(ow), sset = new Set(sw);
      const kept = sw.filter((w) => oset.has(w)).length / sw.length;
      const fromSel = ow.length ? ow.filter((w) => sset.has(w)).length / ow.length : 0;
      if (kept >= 0.8 && fromSel >= 0.6) return null; // same words, reformatted (editors, tables)
      if (kept >= 0.8) return { kind: 'appended' };
      return { kind: 'replaced' };
    }

    // "Copy" buttons are normal. They're only suspicious when they copy
    // something the page doesn't show you.
    const page = normalize(pageText);
    const cmd = findCommand(out);
    if (cmd && (!page.includes(normalize(cmd)) || /[‪-‮⁦-⁩]/.test(out))) return { kind: 'pastejack' };
    const missing = findAddresses(out).find((a) => !pageText.includes(a.value));
    if (missing && findAddresses(pageText).some((p) => p.coin === missing.coin && p.value !== missing.value)) {
      return { kind: 'address-swap', coin: missing.coin };
    }
    return null;
  }

  // Login providers whose address a fake pop-up would show: [host, path or null].
  const PROVIDERS = [
    [/^accounts\.google\.com$/, null],
    [/^login\.(?:microsoftonline|live|microsoft|windows)\.(?:com|net)$/, null],
    [/^(?:appleid|idmsa|account)\.apple\.com$/, null],
    [/^(?:www\.|m\.|web\.)?facebook\.com$/, null],
    [/^(?:www\.)?github\.com$/, /^\/(?:login|session)/],
    [/^login\.yahoo\.com$/, null],
    [/^steamcommunity\.com$/, /^\/(?:openid|login)/],
    [/^store\.steampowered\.com$/, /^\/login/],
    [/^(?:www\.)?discord\.com$/, /^\/(?:login|oauth2)/],
    [/^(?:www\.|api\.)?(?:twitter|x)\.com$/, /^\/(?:i\/flow\/login|oauth|login)/],
    [/^(?:www\.)?linkedin\.com$/, /^\/(?:login|uas|oauth)/],
    [/^login\.salesforce\.com$/, null],
    [/^auth\.services\.adobe\.com$/, null],
    [/^(?:www\.)?paypal\.com$/, /^\/(?:signin|[a-z]{2}\/signin)/],
    [/^signin\.aws\.amazon\.com$/, null],
    [/^(?:www\.)?amazon\.com$/, /^\/ap\/signin/],
  ];
  // The whole text must look like an address bar: optional lock, scheme, host, path.
  const ADDRESS_BAR_RE = /^\s*(?:[\u{1F512}\u{1F510}]\s*)?(?:https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,})(\/[^\s]*)?\s*$/iu;

  /** Provider host if `text` looks like a login provider's address bar, else null. */
  function findProvider(text) {
    const s = String(text ?? '');
    if (s.length > 300) return null;
    const m = ADDRESS_BAR_RE.exec(s);
    if (!m) return null;
    const host = m[1].toLowerCase(), path = m[2] || '/';
    for (const [hostRe, pathRe] of PROVIDERS) {
      if (hostRe.test(host) && (!pathRe || pathRe.test(path))) return host;
    }
    return null;
  }

  // Autofill: which personal detail a field asks for, or null.
  function autofillKind({ autocomplete = '', type = '', name = '', id = '' }) {
    for (const t of String(autocomplete).toLowerCase().split(/\s+/)) {
      if (t === 'email') return 'email';
      if (t.startsWith('tel')) return 'phone';
      if (/^(?:name|given-name|family-name|additional-name|honorific-prefix|honorific-suffix)$/.test(t)) return 'name';
      if (/^(?:street-address|address-line[123]|address-level[134])$/.test(t)) return 'address';
      if (t === 'address-level2') return 'city';
      if (t === 'postal-code') return 'postal code';
      if (t === 'country' || t === 'country-name') return 'country';
      if (t.startsWith('bday')) return 'birthday';
      if (t === 'cc-number') return 'card number';
      if (t.startsWith('cc-exp')) return 'card expiry';
      if (t === 'cc-csc') return 'card security code';
      if (/^cc-(?:name|given-name|family-name)$/.test(t)) return 'cardholder name';
    }
    const ty = String(type).toLowerCase();
    if (ty === 'email') return 'email';
    if (ty === 'tel') return 'phone';
    // "billingFirst_name" -> "billing first name"
    const s = ` ${String(name)} ${String(id)} `.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase().replace(/[_\-.[\]]+/g, ' ');
    if (/\b(?:cc|card|credit) ?(?:num|number|no)\b|\bcardnumber\b|\bccnum/.test(s)) return 'card number';
    if (/\b(?:cvv|cvc|csc|cvv2)\b|\bsecurity ?code\b/.test(s)) return 'card security code';
    if (/\b(?:cc|card) ?exp|\bexpir/.test(s)) return 'card expiry';
    if (/\b(?:cc|card) ?(?:name|holder)\b|\bcardholder\b/.test(s)) return 'cardholder name';
    if (/\be ?mail\b/.test(s)) return 'email';
    if (/\b(?:phone|mobile|tel|telephone|cell)\b/.test(s)) return 'phone';
    if (/\b(?:first|last|full|given|family|sur|middle) ?name\b|\b(?:fname|lname|surname)\b|^ name /.test(s)) return 'name';
    if (/\b(?:zip|postal|postcode|zipcode)\b/.test(s)) return 'postal code';
    if (/\b(?:address|street|addr)\b/.test(s)) return 'address';
    if (/\b(?:city|town)\b/.test(s)) return 'city';
    if (/\bcountry\b/.test(s)) return 'country';
    if (/\b(?:birthday|birthdate|birth|bday|dob)\b/.test(s)) return 'birthday';
    return null;
  }

  const helpers = { regDomain, findAddresses, findCommand, preview, classifyClipboard, findProvider, autofillKind };
  if (typeof window === 'undefined') { globalThis.__shcGuardHelpers = helpers; return; } // Node tests

  // ---- Everything below runs in the page --------------------------------------
  if (window.__shcGuardsLoaded) return;
  window.__shcGuardsLoaded = true;

  const settings = { autofillGuard: true, clipboardGuard: true, bitbGuard: true, tabnabGuard: true };
  const KIND_SETTING = { autofill: 'autofillGuard', clipboard: 'clipboardGuard', bitb: 'bitbGuard', tabnab: 'tabnabGuard' };
  chrome.storage.local.get(settings).then((v) => { Object.assign(settings, v); scheduleScan(); }).catch(() => {});
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    let changed = false;
    for (const k of Object.keys(settings)) {
      if (changes[k]) { settings[k] = changes[k].newValue !== false; changed = true; }
    }
    if (!changed) return;
    for (const [kind, key] of Object.entries(KIND_SETTING)) if (!settings[key]) report(kind, null);
    if (!settings.autofillGuard) hideTip();
    scheduleScan();
  });

  const send = (msg) => {
    try { chrome.runtime.sendMessage(msg).catch(() => {}); } catch { /* extension reloaded */ }
  };

  // Send a kind's data to the background only when it changed.
  const lastSent = {};
  function report(kind, data) {
    const json = JSON.stringify(data);
    if (lastSent[kind] === json) return;
    lastSent[kind] = json;
    send({ type: 'guard', kind, data });
  }

  // ---- UI: shared with page.js (src/content/ui.js, loaded first) -------------
  const ui = globalThis.__shcUI;
  const el = ui.el;
  const hideTip = ui.hideTip;
  const showBanner = ui.banner;

  // ---- Visibility helpers ------------------------------------------------------
  const rectOf = (e) => e.getBoundingClientRect();
  const rendered = (e) => (typeof e.checkVisibility === 'function' ? e.checkVisibility() : e.getClientRects().length > 0);

  function clipped(s) {
    if (s.clip && s.clip !== 'auto' && (s.position === 'absolute' || s.position === 'fixed')) return true;
    return /inset\(\s*(?:50|100)%|circle\(\s*0(?:px)?[\s)]|polygon\(\s*0px 0px\s*\)/.test(s.clipPath || '');
  }

  // 'none' = not rendered at all (display:none: browsers don't autofill it),
  // 'hidden' = rendered but the user can't see it, 'visible' otherwise.
  function visibility(field) {
    if (!rendered(field)) return 'none';
    const s = getComputedStyle(field);
    if (s.visibility === 'hidden' || s.visibility === 'collapse') return 'hidden';
    const r = rectOf(field);
    if (r.width <= 2 || r.height <= 2 || clipped(s)) return 'hidden';
    const docW = Math.max(document.documentElement.scrollWidth, innerWidth);
    const docH = Math.max(document.documentElement.scrollHeight, innerHeight);
    if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0 || r.left + scrollX >= docW || r.top + scrollY >= docH) return 'hidden';
    let opacity = 1;
    for (let e = field, d = 0; e && e !== document.body && d < 15; e = e.parentElement, d++) {
      const es = e === field ? s : getComputedStyle(e);
      opacity *= parseFloat(es.opacity) || 0;
      if (opacity < 0.05) return 'hidden';
      if (e !== field) {
        if (clipped(es)) return 'hidden';
        if (es.overflow !== 'visible') {
          const er = rectOf(e);
          if (er.width <= 2 || er.height <= 2) return 'hidden';
        }
      }
    }
    return 'visible';
  }

  // ---- 1. Hidden autofill fields --------------------------------------------
  const NOT_FILLABLE = new Set(['hidden', 'password', 'checkbox', 'radio', 'submit', 'button', 'reset', 'file', 'image', 'range', 'color']);
  const fillable = (f) => (f instanceof HTMLInputElement && !NOT_FILLABLE.has(f.type.toLowerCase()))
    || f instanceof HTMLSelectElement || f instanceof HTMLTextAreaElement;
  // Anti-spam "honeypot" fields are hidden on purpose and opt out of autofill.
  const honeypot = (f) => f.getAttribute('tabindex') === '-1'
    && (/^(?:off|nope|false)$/i.test(f.getAttribute('autocomplete') || '') || f.getAttribute('aria-hidden') === 'true');

  function groupFields(form) {
    const all = form ? Array.from(form.elements) : Array.from(document.querySelectorAll('input, select, textarea')).filter((f) => !f.form);
    return all.slice(0, 300).filter(fillable);
  }

  /** { kinds: Set, hidden: [{ field, kind }], sensitive: bool } for one form (or the form-less fields). */
  // Visibility needs layout reads, so it is only checked for autofill-type fields
  // (and for the others only when a hidden sensitive field needs a visible neighbour).
  function analyzeGroup(form) {
    const fields = groupFields(form);
    const kinds = fields.map((f) => autofillKind({ autocomplete: f.getAttribute('autocomplete') || '', type: f.getAttribute('type') || '', name: f.getAttribute('name') || '', id: f.id || '' }));
    if (!kinds.some(Boolean)) return { sensitive: false, hidden: [] };
    const visibleKinds = new Set();
    let visibleCount = 0;
    const hiddenSensitive = [];
    fields.forEach((f, i) => {
      const kind = kinds[i];
      if (!kind) return;
      const v = visibility(f);
      if (v === 'visible') { visibleCount++; visibleKinds.add(kind); }
      else if (v === 'hidden' && !honeypot(f)) hiddenSensitive.push({ field: f, kind });
    });
    if (hiddenSensitive.length && !visibleCount) visibleCount = fields.some((f, i) => !kinds[i] && visibility(f) === 'visible') ? 1 : 0;
    // A hidden copy of a field you can see (e.g. a layout duplicate) leaks nothing new.
    const hidden = visibleCount ? hiddenSensitive.filter((h) => !visibleKinds.has(h.kind)) : [];
    return { sensitive: true, hidden };
  }

  function scanAutofill() {
    const groups = [...Array.from(document.forms).slice(0, 50), null];
    const out = { sensitiveForms: 0, forms: 0, hidden: 0, kinds: [] };
    const kinds = new Set();
    for (const form of groups) {
      const g = analyzeGroup(form);
      if (g.sensitive) out.sensitiveForms++;
      if (!g.hidden.length) continue;
      out.forms++;
      out.hidden += g.hidden.length;
      for (const h of g.hidden) kinds.add(h.kind);
    }
    out.kinds = [...kinds].slice(0, 12);
    return out;
  }

  const warnedForms = new WeakSet();
  let warnedFormless = false;

  document.addEventListener('focusin', (e) => {
    try {
      const field = e.target;
      if (!settings.autofillGuard || !(field instanceof Element) || !fillable(field)) return;
      const form = field.form ?? null;
      if (form ? warnedForms.has(form) : warnedFormless) return;
      const g = analyzeGroup(form);
      if (!g.hidden.length) return;
      if (form) warnedForms.add(form); else warnedFormless = true;
      const kinds = [...new Set(g.hidden.map((h) => h.kind))];
      const ul = el('ul');
      for (const k of kinds) ul.append(el('li', null, k));
      ui.showTip(field, {
        title: 'This form has hidden fields',
        nodes: [
          el('div', 'text', "If you use autofill, your browser could also fill in these fields you can't see:"),
          ul,
          el('div', 'text', 'Type the visible fields by hand instead of using autofill.'),
        ],
        dismiss: true,
        placement: 'above',
      });
    } catch { /* never break the page */ }
  }, true);

  // ---- 2. Clipboard hijacking -----------------------------------------------
  const clip = { copies: 0, appended: 0, modified: 0, pastejack: 0, addressSwap: 0 };
  const COUNTER = { 'address-swap': 'addressSwap', pastejack: 'pastejack', replaced: 'modified', appended: 'appended' };

  function visiblePageText() {
    let text = '';
    try { text = (document.body?.innerText || '').slice(0, 200_000); } catch { /* ignore */ }
    // Read-only inputs often show deposit addresses; hidden ones don't count.
    for (const f of Array.from(document.querySelectorAll('input:not([type="password" i]), textarea')).slice(0, 200)) {
      try { if (f.value && visibility(f) === 'visible') text += `\n${f.value.slice(0, 500)}`; } catch { /* ignore */ }
    }
    return text;
  }

  const str = (v) => (typeof v === 'string' ? v.slice(0, 4000) : '');

  function onClip(d) {
    if (!settings.clipboardGuard) return;
    const programmatic = !!d.programmatic;
    const written = str(d.written);
    if ((d.via === 'copy' || d.via === 'copy-plain') && !programmatic) clip.copies++; // copies the user made
    const selection = str(d.selection);
    const needPage = written.trim() && (programmatic || !selection.trim());
    const result = classifyClipboard({
      selection, written, programmatic, hidden: str(d.hidden), pageText: needPage ? visiblePageText() : '',
    });
    if (result) {
      clip[COUNTER[result.kind]]++;
      const last = { kind: result.kind };
      if (result.kind !== 'appended' && result.kind !== 'replaced') last.preview = preview(written, 40); // attacker text only
      if (result.coin) last.coin = result.coin;
      clip.last = last;
      warnClipboard(result, written);
    }
    report('clipboard', { ...clip });
  }

  function warnClipboard(result, written) {
    const now = { label: 'Now on your clipboard:', value: preview(written, 80) };
    const key = `clip:${result.kind}:${written.slice(0, 200)}`;
    if (result.kind === 'address-swap') {
      showBanner(key, 'fail', 'This page swapped the address you copied', [
        { text: `The page put a different ${result.coin || 'crypto'} address on your clipboard. If you paste it and send money, it goes to someone else.` },
        now,
        { text: 'Copy the address again from a source you trust, and check every character after pasting.' },
      ]);
    } else if (result.kind === 'pastejack') {
      showBanner(key, 'fail', 'This page put a hidden command on your clipboard', [
        { text: "What you paste isn't what you selected. Don't paste it into a terminal, PowerShell or the Windows Run box (Win+R): it could install malware." },
        now,
      ]);
    } else if (result.kind === 'replaced') {
      showBanner(key, 'warn', 'This page changed what you copied', [
        { text: "What you paste won't be what you selected. Check it before you use it." },
        now,
      ]);
    }
  }

  window.addEventListener('message', (e) => {
    try {
      if (e.source !== window || e.data?.__siteHealthCheck !== 'clip' || typeof e.data.via !== 'string') return;
      onClip(e.data);
    } catch { /* never break the page */ }
  });

  // ---- 3. Browser-in-the-browser ---------------------------------------------
  const pageReg = regDomain(location.hostname);
  const warnedProviders = new Set();
  let bitbFound = null;

  // A login provider's address shown inside `container`, above the login content `cand`.
  function providerIn(container, cand) {
    const candTop = rectOf(cand).top;
    const nodes = Array.from(container.querySelectorAll('*')).slice(0, 400);
    for (const n of nodes) {
      let text = null;
      if (n instanceof HTMLInputElement) text = n.value;
      else if (n.childElementCount <= 6) text = n.textContent;
      if (!text || text.length < 8 || text.length > 300) continue;
      const host = findProvider(text);
      if (!host || regDomain(host) === pageReg) continue;
      const r = rectOf(n);
      // The fake address bar sits at the top of the fake window, above the login form.
      if (r.width > 0 && r.height > 0 && r.bottom <= candTop + 5) return host;
    }
    return null;
  }

  function scanBitb() {
    const cands = Array.from(document.querySelectorAll('iframe, input[type="password" i], input[type="email" i], input[autocomplete~="username" i]'))
      .slice(0, 60)
      .filter((c) => { const r = rectOf(c); return r.width > 20 && r.height > 10 && rendered(c); });
    const checked = new Set();
    for (const c of cands) {
      for (let e = c.parentElement, d = 0; e && e !== document.body && e !== document.documentElement && d < 15; e = e.parentElement, d++) {
        if (checked.has(e)) break;
        checked.add(e);
        const s = getComputedStyle(e);
        if (s.position !== 'fixed' && s.position !== 'absolute') continue;
        const r = rectOf(e);
        if (r.width < 250 || r.height < 200) continue;
        const provider = providerIn(e, c);
        if (provider) {
          return { candidates: cands.length, detected: 1, provider, hasIframe: !!e.querySelector('iframe'), hasPassword: !!e.querySelector('input[type="password" i]') };
        }
      }
    }
    return { candidates: cands.length, detected: 0 };
  }

  function warnBitb(found) {
    if (warnedProviders.has(found.provider)) return;
    warnedProviders.add(found.provider);
    showBanner(`bitb:${found.provider}`, 'fail', 'Fake login window', [
      { text: `This "${found.provider}" sign-in window is part of the page (${location.hostname || 'this page'}), not a real browser pop-up.` },
      { text: "Real pop-ups are separate windows you can drag outside the browser window. Don't enter your password here." },
    ]);
  }

  // ---- 4. Reverse tabnabbing ---------------------------------------------------
  const tabnab = { openerLinks: 0 };
  const HOST_RE = /^[a-z0-9.-]{1,253}$/i;

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type !== 'tabnab-warning') return false;
    sendResponse({ ok: true });
    try {
      const from = String(msg.from ?? '').slice(0, 253), to = String(msg.to ?? '').slice(0, 253);
      if (!settings.tabnabGuard || !HOST_RE.test(from) || !HOST_RE.test(to)) return false;
      tabnab.swapped = { from, to };
      report('tabnab', { ...tabnab });
      const show = () => showBanner(`tabnab:${from}:${to}`, 'fail', 'This tab changed while you were away', [
        { text: `While you were in another tab, this tab changed from ${from} to ${to}.` },
        { text: "If you didn't do this, it may be a fake page. Don't log in here: close this tab and open the site yourself." },
      ]);
      if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', show, { once: true });
      else show();
    } catch { /* never break the page */ }
    return false;
  });

  // ---- Scans (throttled; re-run when the page changes) ------------------------
  let scanTimer = 0, lastScan = 0;
  const MIN_GAP = 2000;

  function runScans() {
    scanTimer = 0;
    lastScan = Date.now();
    if (!document.body) return;
    try {
      if (settings.autofillGuard) report('autofill', scanAutofill());
      if (settings.bitbGuard) {
        const b = scanBitb();
        // Once found, keep reporting it even if the fake window is closed again.
        if (b.detected) bitbFound = b;
        report('bitb', bitbFound ? { ...bitbFound, candidates: Math.max(bitbFound.candidates, b.candidates) } : b);
        if (b.detected) warnBitb(b);
      }
      if (settings.tabnabGuard) {
        tabnab.openerLinks = document.querySelectorAll('a[target="_blank" i][rel~="opener" i]').length;
        report('tabnab', { ...tabnab });
      }
      if (settings.clipboardGuard) report('clipboard', { ...clip });
    } catch { /* never break the page */ }
  }

  function scheduleScan() {
    if (scanTimer || document.readyState === 'loading' || document.hidden) return;
    scanTimer = setTimeout(runScans, Math.max(300, lastScan + MIN_GAP - Date.now()));
  }

  // Login-related checks (hidden autofill fields, fake login windows) only matter on
  // pages with form fields or embedded frames. Until one appears, a light watch for
  // added elements is enough; the full watch (attribute changes too, to catch a
  // fake window being shown) starts only then.
  const hasFormsOrFrames = () => !!document.querySelector('input:not([type="hidden" i]), select, textarea, iframe');
  let fullWatch = false;
  function startFullWatch() {
    if (fullWatch) return;
    fullWatch = true;
    try {
      new MutationObserver(scheduleScan).observe(document.documentElement, {
        childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'class', 'hidden', 'open'],
      });
    } catch { /* ignore */ }
    scheduleScan();
  }
  function start() {
    scheduleScan();
    if (hasFormsOrFrames()) return startFullWatch();
    let pending = false;
    const light = new MutationObserver(() => {
      if (pending) return;
      pending = true;
      setTimeout(() => { // at most one check per 500 ms
        pending = false;
        if (!hasFormsOrFrames()) return;
        light.disconnect();
        startFullWatch();
      }, 500);
    });
    try { light.observe(document.documentElement, { childList: true, subtree: true }); } catch { /* ignore */ }
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();
  window.addEventListener('load', () => setTimeout(scheduleScan, 1500), { once: true });
  document.addEventListener('visibilitychange', scheduleScan); // catch up on changes made while hidden
})();
