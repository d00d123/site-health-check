// MAIN world, document_start: everything Site Health Check needs to see from
// inside the page's own JavaScript, in one script so it's injected once.
// It runs before page scripts and only observes; findings go to the isolated
// content scripts via window.postMessage, which treat them as untrusted.
//
// Sections:
//   1. Clipboard watching        → guards.js (clipboard hijacking)
//   2. Card-skimmer detection    → formjack.js
//   3. Notifications & pop-ups   → spam.js
//   4. Library versions          → page.js (outdated libraries)
//
// Everything is wrapped in one function so nothing leaks into the page's global
// scope. When unit tests load this file in Node (no window), sections 2 and 3
// export their pure helpers and the browser-only sections are skipped.
(() => {
  const NODE = typeof window === 'undefined';

  // ---- Shared helpers --------------------------------------------------------------
  const MULTI = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'ne.jp', 'co.nz', 'co.in', 'co.kr', 'com.br', 'com.mx', 'com.ar', 'co.za', 'com.cn', 'com.tw', 'com.hk', 'com.sg', 'com.tr', 'github.io', 'gitlab.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'blogspot.com', 'appspot.com', 'web.app', 'firebaseapp.com', 'azurewebsites.net', 'cloudfront.net', 'glitch.me']);
  const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
  /** "login.shop.example.co.uk" -> "example.co.uk" (www. ignored) */
  function regDomain(host) {
    const h = String(host || '').toLowerCase().replace(/\.$/, '');
    if (IP_RE.test(h) || h.startsWith('[')) return h;
    const parts = h.replace(/^www\./, '').split('.');
    if (parts.length <= 2) return parts.join('.');
    const lastTwo = parts.slice(-2).join('.');
    return MULTI.has(lastTwo) ? parts.slice(-3).join('.') : lastTwo;
  }

  // ==== 1. Clipboard watching for the clipboard-hijacking guard ------------
  // Runs in the page's MAIN world at document_start, before page scripts, so it
  // can see when the page writes to the clipboard. It never blocks or changes
  // anything; it reports to the isolated guards script (guards.js) via
  // window.postMessage, which decides whether the write was suspicious.
  //
  // Reported events: { __siteHealthCheck: 'clip', via, selection, written, programmatic, hidden }
  // via 'copy'       a copy/cut event where the page replaced the data with setData()
  // via 'copy-plain' a copy/cut event the page left alone (selection = what was copied)
  // via 'writeText' / 'write'  navigator.clipboard calls
  (() => {
    if (NODE) return;
    const MAX = 4000; // clipboard text is analyzed in the page; only short previews ever leave it
    const post = (msg) => {
      try { window.postMessage({ __siteHealthCheck: 'clip', ...msg }, '*'); } catch { /* never break the page */ }
    };
    const cut = (s) => String(s ?? '').slice(0, MAX);

    let programmatic = 0; // > 0 while the page runs document.execCommand('copy')
    let current = null; // the copy event being dispatched right now
    let lastCopy = null; // { selection, at } of the last copy the user made

    function selectedText() {
      try {
        const a = document.activeElement;
        // getSelection() is empty for text selected inside <input> / <textarea>.
        if (a && (a instanceof HTMLTextAreaElement || a instanceof HTMLInputElement) && a.selectionEnd > a.selectionStart) {
          return a.value.slice(a.selectionStart, a.selectionEnd);
        }
        return String(window.getSelection() ?? '');
      } catch { return ''; }
    }

    // Text inside the selection that the user can't see (font-size 0, transparent,
    // off-screen). The classic "pastejacking" trick hides a command in the middle
    // of an innocent-looking snippet.
    function hiddenSelectedText() {
      try {
        const sel = window.getSelection();
        if (!sel || !sel.rangeCount || sel.isCollapsed) return '';
        const range = sel.getRangeAt(0);
        const root = range.commonAncestorContainer;
        const walker = document.createTreeWalker(root.nodeType === 1 ? root : root.parentNode, NodeFilter.SHOW_TEXT);
        let out = '', n = 0;
        for (let node = walker.nextNode(); node && n < 500; node = walker.nextNode(), n++) {
          if (!node.data.trim() || !range.intersectsNode(node)) continue;
          if (isHidden(node.parentElement)) out += node.data;
          if (out.length > 500) break;
        }
        return out;
      } catch { return ''; }
    }

    function isHidden(el) {
      for (let e = el, depth = 0; e && depth < 6; e = e.parentElement, depth++) {
        const s = getComputedStyle(e);
        if (parseFloat(s.fontSize) < 2 || parseFloat(s.opacity) < 0.1 || s.color === 'rgba(0, 0, 0, 0)') return true;
        if (s.position === 'absolute' || s.position === 'fixed') {
          const r = e.getBoundingClientRect();
          if (r.right < 0 || r.bottom < 0 || r.left > innerWidth + 1000) return true;
        }
      }
      return false;
    }

    function onCopy(e) {
      try {
        current = { dt: e.clipboardData, written: null, selection: selectedText(), programmatic: programmatic > 0 };
        const ev = current;
        if (!ev.programmatic && e.isTrusted) {
          lastCopy = { selection: ev.selection, at: Date.now() };
          ev.hidden = hiddenSelectedText();
        }
        // setTimeout runs after every page listener for this event has finished.
        setTimeout(() => {
          if (current === ev) current = null;
          if (ev.written != null && e.defaultPrevented) {
            post({ via: 'copy', selection: cut(ev.selection), written: cut(ev.written), programmatic: ev.programmatic, hidden: cut(ev.hidden) });
          } else {
            // Unchanged copy: the browser copies the selection itself.
            post({ via: 'copy-plain', selection: cut(ev.selection), written: cut(ev.selection), programmatic: ev.programmatic, hidden: cut(ev.hidden) });
          }
        }, 0);
      } catch { /* never break the page */ }
    }
    window.addEventListener('copy', onCopy, true);
    window.addEventListener('cut', onCopy, true);

    // DataTransfer.setData during a copy event replaces what gets copied.
    const DT = window.DataTransfer?.prototype;
    const origSetData = DT?.setData;
    if (typeof origSetData === 'function') {
      DT.setData = function setData(format, data) {
        try {
          if (current && current.dt === this && /^text(\/plain)?$/i.test(String(format))) current.written = String(data ?? '');
        } catch { /* never break the page */ }
        return origSetData.apply(this, arguments);
      };
    }

    // Pages often copy by selecting a (hidden) textarea and calling execCommand('copy').
    const origExec = Document.prototype.execCommand;
    if (typeof origExec === 'function') {
      Document.prototype.execCommand = function execCommand(cmd) {
        const isCopy = typeof cmd === 'string' && /^(copy|cut)$/i.test(cmd);
        if (isCopy) programmatic++;
        try { return origExec.apply(this, arguments); } finally { if (isCopy) programmatic--; }
      };
    }

    // A write right after the user copied (e.g. a copy handler that calls
    // writeText) is compared with what they selected; any other write is
    // treated as a "Copy" button.
    const report = (via, text) => {
      const recent = lastCopy && Date.now() - lastCopy.at < 500;
      post({ via, selection: recent ? cut(lastCopy.selection) : '', written: cut(text), programmatic: !recent, hidden: '' });
    };

    const CB = window.Clipboard?.prototype;
    const origWriteText = CB?.writeText;
    if (typeof origWriteText === 'function') {
      CB.writeText = function writeText(text) {
        try { report('writeText', text); } catch { /* never break the page */ }
        return origWriteText.apply(this, arguments); // called synchronously to keep user activation
      };
    }
    const origWrite = CB?.write;
    if (typeof origWrite === 'function') {
      CB.write = function write(items) {
        try {
          for (const item of Array.from(items ?? []).slice(0, 5)) {
            if (!item?.types?.includes('text/plain')) continue;
            item.getType('text/plain').then((b) => b.text()).then((t) => report('write', t), () => {});
          }
        } catch { /* never break the page */ }
        return origWrite.apply(this, arguments);
      };
    }
  })();

  // ==== 2. Card-skimmer (formjacking) detection ----------------------------
  // Runs in the page's MAIN world at document_start, before page scripts, to spot
  // formjacking ("Magecart" card skimmers and keyloggers): scripts that harvest
  // what you type into card and password fields and send it to another site.
  //
  // It never blocks or changes anything. It watches:
  // - key/input listeners attached to sensitive fields (or their forms / the
  // whole page) and which script attached them (from the call stack);
  // - reads of a sensitive field's .value, and which script did the read;
  // - outgoing requests (fetch, XHR, sendBeacon, WebSocket, <img>/<script> src)
  // to a different site whose URL or body contains a value currently typed
  // into a sensitive field (also URL-encoded, base64 and digits-only forms).
  // Typed values never leave this closure: the isolated script (formjack.js) only
  // gets field kinds, hosts, channel names and booleans, via window.postMessage:
  // { __siteHealthCheck: 'formjack', sensitiveFields, fieldKinds, listeners, exfil }
  (() => {
    // ---- Pure helpers (no DOM; exported for Node unit tests when there's no window) ----


    const HIGH_KINDS = ['card number', 'card security code', 'card expiry', 'password'];
    const TEXTY = new Set(['', 'text', 'password', 'tel', 'email', 'number', 'search']);

    /** Kind of a sensitive input from its attributes, or null. */
    function fieldKind({ type = '', autocomplete = '', name = '', id = '', placeholder = '', ariaLabel = '' } = {}) {
      const ty = String(type || '').toLowerCase();
      if (!TEXTY.has(ty)) return null;
      for (const t of String(autocomplete || '').toLowerCase().split(/\s+/)) {
        if (t === 'one-time-code') return null;
        if (t === 'cc-number') return 'card number';
        if (t === 'cc-csc') return 'card security code';
        if (t.startsWith('cc-exp')) return 'card expiry';
        if (t === 'current-password' || t === 'new-password') return 'password';
      }
      // "billingCardNumber" -> "billing card number"
      const s = ` ${name} ${id} ${placeholder} ${ariaLabel} `.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase().replace(/[_\-.[\]:]+/g, ' ');
      if (/\b(?:otp|2fa|mfa|one ?time|verification|totp)\b/.test(s)) return null;
      if (ty === 'password') return 'password';
      if (/\b(?:cc|card|credit) ?(?:num|number|no)\b|\bcardnumber\b|\bccnum|\b\d{4} ?\d{4} ?\d{4} ?\d{4}\b/.test(s)) return 'card number';
      if (/\b(?:cvv|cvc|csc|cvv2|cvn)\b|\bcard ?(?:security|verification) ?(?:code|number)\b/.test(s)) return 'card security code';
      if (/\b(?:cc|card) ?exp|\bexpir|\bmm ?\/ ?yy\b/.test(s)) return 'card expiry';
      if (/\bpass ?(?:word|wd)\b|\bpwd\b|\bpasswort\b|\bcontrase(?:n|ñ)a\b|\bmot de passe\b/.test(s)) return 'password';
      if (ty === 'email' || /\be ?mail\b/.test(s)) return 'email';
      if (ty === 'tel' || /\b(?:phone|mobile|telephone|cell)\b/.test(s)) return 'phone';
      return null;
    }

    // Shared library CDNs: code there is usually called by the page's own scripts,
    // so it neither clears nor blames a call on its own.
    const CDN_HOSTS = new Set(['cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 'unpkg.com', 'code.jquery.com', 'ajax.googleapis.com', 'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com']);
    const FRAME_URL_RE = /(?:blob:)?(?:https?|chrome-extension|moz-extension|safari-web-extension):\/\/[^\s()]+/g;

    /**
     * Which script is behind a call, from an Error stack (Chrome or Firefox format).
     * Extension frames are ignored. A third-party (non-CDN) frame anywhere in the
     * stack wins, so a skimmer can't hide behind the page's own jQuery; otherwise
     * a first-party frame makes it first-party; a CDN-only stack is blamed on the CDN.
     * Returns { scriptHost, firstParty } or null when the stack names no script.
     */
    function attribute(stack, pageHost) {
      const pageReg = regDomain(pageHost);
      const hosts = [];
      for (const m of String(stack || '').slice(0, 8000).match(FRAME_URL_RE) || []) {
        if (/^(?:chrome|moz|safari-web)-extension:/.test(m)) continue;
        const hm = /^(?:blob:)?[a-z]+:\/\/([^/:?#]+)/i.exec(m);
        const host = hm ? hm[1].toLowerCase() : '';
        if (host && !hosts.includes(host)) hosts.push(host);
      }
      if (!hosts.length) return null;
      let first = null, cdn = null;
      for (const h of hosts) {
        if (regDomain(h) === pageReg) first ??= h;
        else if (CDN_HOSTS.has(h)) cdn ??= h;
        else return { scriptHost: h, firstParty: false };
      }
      return first ? { scriptHost: first, firstParty: true } : { scriptHost: cdn, firstParty: false };
    }

    const MAX_TEXT = 100000;
    const decode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
    const B64_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;

    function fromBase64(tok) {
      try {
        let t = tok.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
        if (t.length % 4 === 1) return '';
        t += '='.repeat((4 - (t.length % 4)) % 4);
        const bin = atob(t);
        try { return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))); } catch { return bin; }
      } catch { return ''; }
    }

    function toBase64(s) {
      try { return btoa(String.fromCharCode(...new TextEncoder().encode(s))); } catch { return ''; }
    }

    /**
     * Kinds of `values` ([{ kind, value }]) found in an outgoing URL or body.
     * Tries the raw text, URL-decoded (twice), and base64 tokens decoded. Card
     * numbers also match digits-only ("4111 1111…" vs "41111111…"). Short values
     * (CVC, expiry) only count alongside a matched card number.
     */
    function findValues(text, values) {
      const raw = String(text ?? '').slice(0, MAX_TEXT);
      if (!raw || !Array.isArray(values) || !values.length) return [];
      const d1 = decode(raw.replace(/\+/g, ' '));
      const d2 = decode(d1);
      const pool = [raw, d1, d2];
      let n = 0;
      for (const src of [raw, d1]) {
        for (const tok of src.match(B64_RE) || []) {
          if (n++ >= 30) break;
          const dec = fromBase64(tok.slice(0, 40000));
          if (dec) pool.push(dec, decode(dec));
        }
      }
      const lower = pool.map((s) => s.toLowerCase());
      const digits = pool.map((s) => s.replace(/\D+/g, ''));
      const has = (v) => pool.some((s) => s.includes(v));
      const found = new Set();
      let card = false;
      for (const { kind, value } of values) {
        const v = String(value ?? '').trim();
        if (!v) continue;
        if (kind === 'card number') {
          const d = v.replace(/\D+/g, '');
          if (d.length >= 12 && d.length <= 19 && digits.some((s) => s.includes(d))) { found.add(kind); card = true; }
        } else if (kind === 'password') {
          if (v.length >= 6 && (has(v) || has(toBase64(v)))) found.add(kind);
        } else if (kind === 'email') {
          if (v.length >= 6 && v.includes('@') && lower.some((s) => s.includes(v.toLowerCase()))) found.add(kind);
        } else if (kind === 'phone') {
          const d = v.replace(/\D+/g, '');
          if (d.length >= 7 && (has(v) || has(d))) found.add(kind);
        }
      }
      if (card) {
        for (const { kind, value } of values) {
          const v = String(value ?? '').trim();
          if ((kind === 'card security code' || kind === 'card expiry') && v.length >= 3 && has(v)) found.add(kind);
        }
      }
      return [...found];
    }

    const helpers = { regDomain, fieldKind, attribute, findValues, HIGH_KINDS };
    if (typeof window === 'undefined') { globalThis.__shcFormjackHelpers = helpers; return; } // Node tests

    // ---- Everything below runs in the page --------------------------------------
    // Keep our own references: page scripts run later and could replace these.
    const W = window;
    const apply = Reflect.apply;
    const URL_ = W.URL;
    const setT = W.setTimeout.bind(W);
    const post = W.postMessage.bind(W);
    const ErrorCtor = W.Error;
    const getAttr = Element.prototype.getAttribute;
    const contains = Node.prototype.contains;
    const qsa = Document.prototype.querySelectorAll;
    const valueDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const getValue = valueDesc?.get;
    const typeGet = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type')?.get;
    const isConnected = Object.getOwnPropertyDescriptor(Node.prototype, 'isConnected')?.get;
    const pageHost = String(location.hostname || '').toLowerCase();
    const pageReg = regDomain(pageHost);
    const HIGH = new Set(HIGH_KINDS);
    const MAX_TRACK = 50;

    function stackNow() {
      let old;
      try { old = ErrorCtor.stackTraceLimit; ErrorCtor.stackTraceLimit = 30; } catch { /* not V8 or locked */ }
      let s = '';
      try { s = String(new ErrorCtor().stack || ''); } catch { /* ignore */ }
      try { if (old !== undefined) ErrorCtor.stackTraceLimit = old; } catch { /* ignore */ }
      return s;
    }
    // Calls from the same place (jQuery.event.add, loops) give the same stack, so cache the parse.
    const attrCache = new Map();
    function attributeCached(stack) {
      let r = attrCache.get(stack);
      if (r === undefined) { r = attribute(stack, pageHost); if (attrCache.size < 256) attrCache.set(stack, r); }
      return r;
    }
    const whoCalled = () => attributeCached(stackNow())
      || attribute(document.currentScript?.src || '', pageHost);

    // ---- Sensitive fields ---------------------------------------------------------
    const kindCache = new WeakMap();
    function kindOf(el, fresh = false) {
      if (!(el instanceof HTMLInputElement)) return null;
      if (!fresh && kindCache.has(el)) return kindCache.get(el);
      let k = null;
      try {
        const a = (n) => apply(getAttr, el, [n]) || '';
        k = fieldKind({ type: typeGet ? apply(typeGet, el, []) : a('type'), autocomplete: a('autocomplete'), name: a('name'), id: a('id'), placeholder: a('placeholder'), ariaLabel: a('aria-label') });
      } catch { /* ignore */ }
      kindCache.set(el, k);
      return k;
    }

    // Fields the user has typed into (strong refs, capped). Values are read only
    // when a cross-site request goes out.
    const typed = new Set();
    function onTyped(e) {
      try {
        const t = e.composedPath ? e.composedPath()[0] : e.target;
        const k = kindOf(t, true);
        if (!k || typed.has(t)) return;
        if (typed.size >= MAX_TRACK) typed.delete(typed.values().next().value);
        typed.add(t);
        schedule();
      } catch { /* never break the page */ }
    }

    function currentValues() {
      const out = [];
      for (const el of typed) {
        try {
          if (isConnected && !apply(isConnected, el, [])) continue;
          const value = getValue ? apply(getValue, el, []) : el.value;
          if (value) out.push({ kind: kindOf(el), value });
        } catch { /* ignore */ }
      }
      return out;
    }

    function scanFields() {
      const fields = [];
      try {
        const list = apply(qsa, document, ['input']);
        for (let i = 0; i < list.length && i < 500; i++) {
          const k = kindOf(list[i], true);
          if (k) fields.push([list[i], k]);
        }
      } catch { /* ignore */ }
      return fields;
    }

    // ---- Listeners and value reads by other sites' scripts ---------------------
    const KEY_EVENTS = new Set(['keydown', 'keyup', 'keypress', 'input', 'change', 'blur', 'focusout', 'paste']);
    const PAGE_EVENTS = new Set(['keydown', 'keyup', 'keypress', 'input', 'paste']); // window/document: blur/change are too generic
    const records = new Map(); // scriptHost -> { events:Set, targets:[], page, readKinds:Set }

    function rec(host) {
      let r = records.get(host);
      if (!r) {
        if (records.size >= 30) return null;
        r = { events: new Set(), targets: [], page: false, readKinds: new Set() };
        records.set(host, r);
      }
      return r;
    }

    function noteListener(target, type) {
      let scope;
      if (target === W || target === document || target === document.documentElement || target === document.body) {
        if (!PAGE_EVENTS.has(type)) return;
        scope = 'page';
      } else if (target instanceof Element) scope = 'el';
      else return;
      const who = whoCalled();
      if (!who || who.firstParty || !who.scriptHost) return;
      const r = rec(who.scriptHost);
      if (!r) return;
      r.events.add(type);
      if (scope === 'page') r.page = true;
      else if (r.targets.length < 40 && !r.targets.includes(target)) r.targets.push(target);
      schedule();
    }

    const origAdd = EventTarget.prototype.addEventListener;
    // Our own capture listeners, registered before any page script.
    apply(origAdd, W, ['input', onTyped, true]);
    apply(origAdd, W, ['change', onTyped, true]);
    apply(origAdd, W, ['focusin', (e) => { try { if (kindOf(e.target, true)) schedule(); } catch { /* ignore */ } }, true]);

    EventTarget.prototype.addEventListener = {
      addEventListener(type, listener) {
        try { if (listener && KEY_EVENTS.has(type)) noteListener(this, type); } catch { /* never break the page */ }
        return apply(origAdd, this, arguments);
      },
    }.addEventListener;

    // .value reads of a filled-in card/password field (capped stack captures).
    let readBudget = 400;
    if (getValue && valueDesc.configurable) {
      try {
        Object.defineProperty(HTMLInputElement.prototype, 'value', {
          ...valueDesc,
          get: Object.getOwnPropertyDescriptor({
            get value() {
              const v = apply(getValue, this, []);
              try {
                if (v && readBudget > 0) {
                  const k = kindOf(this);
                  if (k && HIGH.has(k)) {
                    readBudget--;
                    const who = whoCalled();
                    if (who && !who.firstParty && who.scriptHost) {
                      const r = rec(who.scriptHost);
                      if (r && !r.readKinds.has(k)) { r.readKinds.add(k); schedule(); }
                    }
                  }
                }
              } catch { /* never break the page */ }
              return v;
            },
          }, 'value').get,
        });
      } catch { /* leave it alone */ }
    }

    // ---- Exfiltration channels ----------------------------------------------------
    const exfil = [];
    const exfilKeys = new Set();

    function bodyText(body) {
      if (body == null) return '';
      if (typeof body === 'string') return body;
      if (body instanceof URLSearchParams) return body.toString();
      if (typeof FormData !== 'undefined' && body instanceof FormData) {
        let s = '';
        for (const [k, v] of body) { if (typeof v === 'string') s += `${k}=${v}&`; if (s.length > MAX_TEXT) break; }
        return s;
      }
      if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
        const bytes = body instanceof ArrayBuffer ? new Uint8Array(body, 0, Math.min(body.byteLength, MAX_TEXT))
          : new Uint8Array(body.buffer, body.byteOffset, Math.min(body.byteLength, MAX_TEXT));
        try { return new TextDecoder().decode(bytes); } catch { return ''; }
      }
      return '';
    }

    function record(destHost, channel, kinds, where, who) {
      if (!kinds.length) return;
      const key = `${destHost}|${channel}|${kinds.join(',')}`;
      if (exfilKeys.has(key) || exfil.length >= 10) return;
      exfilKeys.add(key);
      exfil.push({ destHost, channel, fieldKinds: kinds, where, scriptHost: who?.scriptHost || '' });
      flush();
    }

    /**
     * `later` optionally returns a Promise of body text (Blob, Request) that can
     * only be read asynchronously; it's only called for cross-site requests.
     */
    /** Parsed URL of a request to another site, or null (same-site or not http/ws). */
    function crossSite(url) {
      let u;
      try { u = new URL_(String(url), location.href); } catch { return null; }
      if (!/^(?:https?|wss?):$/.test(u.protocol)) return null;
      const host = u.hostname.toLowerCase();
      return host && regDomain(host) !== pageReg ? u : null;
    }

    function checkSend(channel, url, body, later) {
      if (!typed.size) return;
      const u = crossSite(url);
      if (!u) return;
      const destHost = u.hostname.toLowerCase();
      const values = currentValues();
      if (!values.length) return;
      const who = whoCalled();
      const inUrl = findValues(u.href, values);
      if (inUrl.length) record(destHost, channel, inUrl, 'url', who);
      const text = bodyText(body);
      if (text) record(destHost, channel, findValues(text, values), 'body', who);
      else if (typeof Blob !== 'undefined' && body instanceof Blob && body.size <= MAX_TEXT) later = () => body.text();
      if (!text && later) {
        try {
          Promise.resolve(later()).then((t) => record(destHost, channel, findValues(t, values), 'body', who), () => {});
        } catch { /* ignore */ }
      }
    }
    const guard = (fn) => { try { if (typed.size) fn(); } catch { /* never break the page */ } };

    const origFetch = W.fetch;
    if (typeof origFetch === 'function') {
      W.fetch = {
        fetch(input, init) {
          guard(() => {
            const isReq = typeof Request !== 'undefined' && input instanceof Request;
            const body = init ? init.body : undefined;
            const url = isReq ? input.url : input;
            // Cloning tees the body stream, so only do it for requests we'll actually inspect.
            const clone = isReq && body == null && input.body && crossSite(url) ? input.clone() : null;
            checkSend('fetch', url, body, clone ? () => clone.text() : null);
          });
          return apply(origFetch, this, arguments);
        },
      }.fetch;
    }

    const xhrUrls = new WeakMap();
    const XP = XMLHttpRequest.prototype;
    const origOpen = XP.open, origSend = XP.send;
    XP.open = {
      open(method, url) {
        try { xhrUrls.set(this, url); } catch { /* ignore */ }
        return apply(origOpen, this, arguments);
      },
    }.open;
    XP.send = {
      send(body) {
        guard(() => checkSend('xhr', xhrUrls.get(this), body));
        return apply(origSend, this, arguments);
      },
    }.send;

    const NP = W.Navigator?.prototype;
    const origBeacon = NP?.sendBeacon;
    if (typeof origBeacon === 'function') {
      NP.sendBeacon = {
        sendBeacon(url, data) {
          guard(() => checkSend('beacon', url, data));
          return apply(origBeacon, this, arguments);
        },
      }.sendBeacon;
    }

    const WSP = W.WebSocket?.prototype;
    const origWsSend = WSP?.send;
    const wsUrl = WSP && Object.getOwnPropertyDescriptor(WSP, 'url')?.get;
    if (typeof origWsSend === 'function') {
      WSP.send = {
        send(data) {
          guard(() => checkSend('websocket', wsUrl ? apply(wsUrl, this, []) : this.url, data));
          return apply(origWsSend, this, arguments);
        },
      }.send;
    }

    // new Image().src = 'https://evil/c?d=…' is the classic skimmer beacon; JSONP-style <script src> too.
    function wrapSrc(Ctor, channel) {
      const proto = Ctor?.prototype;
      const d = proto && Object.getOwnPropertyDescriptor(proto, 'src');
      if (!d?.set || !d.configurable) return;
      const set = d.set;
      Object.defineProperty(proto, 'src', {
        ...d,
        set: Object.getOwnPropertyDescriptor({
          set src(v) {
            guard(() => checkSend(channel, v));
            apply(set, this, [v]);
          },
        }, 'src').set,
      });
    }
    wrapSrc(W.HTMLImageElement, 'image');
    wrapSrc(W.HTMLScriptElement, 'script');
    const origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = {
      setAttribute(name, value) {
        if (typed.size) {
          guard(() => {
            if (String(name).toLowerCase() !== 'src') return;
            const ch = this instanceof HTMLImageElement ? 'image' : this instanceof HTMLScriptElement ? 'script' : null;
            if (ch) checkSend(ch, value);
          });
        }
        return apply(origSetAttr, this, arguments);
      },
    }.setAttribute;

    // ---- Reporting ------------------------------------------------------------------
    const ORDER = ['field', 'form', 'page'];
    function snapshot() {
      const fields = scanFields();
      const kinds = new Set(fields.map(([, k]) => k));
      for (const el of typed) { const k = kindOf(el); if (k) kinds.add(k); }
      const listeners = [];
      for (const [scriptHost, r] of records) {
        const fk = new Set(r.readKinds);
        let scope = r.page ? 'page' : null;
        if (r.page) for (const k of kinds) fk.add(k);
        for (const t of r.targets) {
          const own = kindOf(t);
          if (own) { fk.add(own); scope = 'field'; continue; }
          for (const [el, k] of fields) {
            try {
              if (apply(contains, t, [el])) { fk.add(k); if (scope !== 'field') scope = 'form'; }
            } catch { /* ignore */ }
          }
        }
        if (!fk.size) continue;
        listeners.push({
          scriptHost, events: [...r.events].slice(0, 8), fieldKinds: [...fk], scope: scope || 'none', reads: r.readKinds.size > 0,
        });
      }
      listeners.sort((a, b) => ORDER.indexOf(a.scope) - ORDER.indexOf(b.scope));
      return {
        __siteHealthCheck: 'formjack',
        sensitiveFields: fields.filter(([, k]) => HIGH.has(k)).length,
        fieldKinds: [...kinds],
        listeners: listeners.slice(0, 10),
        exfil: exfil.slice(),
      };
    }

    let lastJson = '', timer = 0;
    function flush() {
      timer = 0;
      try {
        const snap = snapshot();
        const json = JSON.stringify(snap);
        if (json === lastJson) return;
        lastJson = json;
        post(snap, '*');
      } catch { /* never break the page */ }
    }
    function schedule() {
      if (!timer) timer = setT(flush, 500);
    }

    const onReady = () => { schedule(); setT(flush, 2000); };
    if (document.readyState === 'loading') apply(origAdd, document, ['DOMContentLoaded', onReady, { once: true }]);
    else onReady();
    apply(origAdd, W, ['load', () => setT(flush, 1500), { once: true }]);
  })();

  // ==== 3. Notification-spam and pop-under blocking ------------------------
  // MAIN world, document_start: notification-spam and pop-under blocking.
  // - Notification.requestPermission(): held until the isolated script (spam.js)
  // says whether this site may ask. If not, the page gets "default" (as if the
  // user dismissed the prompt) and a banner offers to allow it.
  // - window.open(): a cross-site pop-up opened from a click on a non-interactive
  // part of the page (the classic "click anywhere" pop-under) returns null, the
  // same thing the browser's own pop-up blocker returns, and a banner offers to
  // open it anyway. Real buttons and links, and sign-in/payment pop-ups, still work.
  // The page could forge the isolated script's replies, but that only weakens
  // protection on its own page.
  (() => {
    // ---- Pure helpers (exported for Node tests when there's no window) ----------------
    // Sign-in and payment pop-ups are expected (kept in sync with src/features/tabnab.js).
    const EXPECTED = ['google.com', 'microsoftonline.com', 'live.com', 'apple.com', 'facebook.com', 'github.com', 'okta.com', 'auth0.com',
      'onelogin.com', 'paypal.com', 'stripe.com', 'klarna.com', 'amazon.com', 'twitter.com', 'x.com', 'linkedin.com', 'discord.com'];
    const GESTURE_MS = 1500;

    /**
     * @param {{ url: string, pageHost: string, gesture: { t: number, interactive: boolean } | null, now: number }} o
     * @returns {boolean} true when this looks like a pop-under to block
     */
    function shouldBlockPopup({ url, pageHost, gesture, now }) {
      let u;
      try { u = new URL(url); } catch { return false; }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return false; // about:blank etc. (often filled in by the page later)
      const reg = regDomain(u.hostname);
      if (reg === regDomain(pageHost)) return false; // same site
      if (EXPECTED.includes(reg)) return false; // "Sign in with…", "Pay with…"
      const recent = gesture && now - gesture.t < GESTURE_MS;
      return !(recent && gesture.interactive); // no click at all, or a click on plain content
    }

    const helpers = { shouldBlockPopup, regDomain };
    if (typeof window === 'undefined') { globalThis.__shcSpamMainHelpers = helpers; return; }

    // ---- Page side -------------------------------------------------------------------
    if (window.__shcSpamMain) return;
    window.__shcSpamMain = true;

    const post = (data) => window.postMessage({ __siteHealthCheck: 'spam', ...data }, '*');
    const config = { popups: true }; // until spam.js sends the real settings
    const pending = new Map();
    let seq = 0;

    window.addEventListener('message', (e) => {
      if (e.source !== window || !e.data) return;
      const d = e.data;
      if (d.__siteHealthCheck === 'spam-config') config.popups = d.popups !== false;
      if (d.__siteHealthCheck === 'spam-reply' && pending.has(d.id)) {
        const resolve = pending.get(d.id);
        pending.delete(d.id);
        resolve(d);
      }
      if (d.__siteHealthCheck === 'spam-allow-notifications' && origRequest) {
        // The user just clicked "Allow" in our banner, so the page has a fresh user activation.
        // The site's own request already got "default", so tell spam.js the outcome; it offers a reload.
        try {
          Promise.resolve(origRequest()).then((result) => post({ kind: 'notification-result', result: String(result) }), () => {});
        } catch { /* ignore */ }
      }
    });

    const ask = (data) => new Promise((resolve) => {
      const id = `${Date.now().toString(36)}-${++seq}-${Math.random().toString(36).slice(2)}`;
      pending.set(id, resolve);
      post({ ...data, id });
      // If the extension doesn't answer (e.g. it was just reloaded), don't break the site.
      setTimeout(() => { if (pending.delete(id)) resolve({ allow: true }); }, 2000);
    });

    // Notifications
    const N = window.Notification;
    const origRequest = N && typeof N.requestPermission === 'function' ? N.requestPermission.bind(N) : null;
    if (origRequest) {
      const requestPermission = function requestPermission(callback) {
        const result = (N.permission !== 'default'
          ? Promise.resolve(N.permission) // already decided by the user: nothing to intercept
          : ask({ kind: 'notification' }).then((d) => (d.allow ? origRequest() : 'default')));
        if (typeof callback === 'function') result.then(callback, () => {});
        return result;
      };
      try { Object.defineProperty(N, 'requestPermission', { value: requestPermission, writable: true, configurable: true }); } catch { /* leave it */ }
    }

    // Pop-unders: remember what the user last clicked, before page scripts see the event.
    const INTERACTIVE = 'a[href],button,input[type="submit"],input[type="button"],input[type="image"],select,summary,label,[role="button"],[role="link"],[role="menuitem"],[role="tab"],[onclick]';
    let gesture = null;
    const looksClickable = (el) => {
      for (let n = el, i = 0; n instanceof Element && i < 4; n = n.parentElement, i++) {
        if (n.matches(INTERACTIVE)) return true;
        try { if (getComputedStyle(n).cursor === 'pointer') return true; } catch { /* ignore */ }
      }
      return false;
    };
    // Only the click target and time are recorded here; whether it looked clickable is
    // worked out lazily inside window.open, so ordinary clicks cost almost nothing.
    window.addEventListener('pointerdown', (e) => { gesture = { t: Date.now(), target: e.target }; }, true);
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') gesture = { t: Date.now(), target: document.activeElement };
    }, true);

    const origOpen = window.open;
    window.open = function open(url) {
      try {
        if (config.popups && url != null && url !== '') {
          const abs = new URL(String(url), location.href).href;
          const g = gesture && { t: gesture.t, interactive: looksClickable(gesture.target) };
          if (shouldBlockPopup({ url: abs, pageHost: location.hostname, gesture: g, now: Date.now() })) {
            post({ kind: 'popup-blocked', url: abs.slice(0, 500) });
            return null;
          }
        }
      } catch { /* never break the page */ }
      return Reflect.apply(origOpen, this, arguments);
    };
  })();

  // ==== 4. JavaScript library versions -------------------------------------
  // MAIN world, document_start: reports which common JavaScript libraries (and
  // versions) the page uses, so outdated ones with known vulnerabilities can be
  // flagged. Library versions are only readable from the page's own globals,
  // which is why this runs in the MAIN world. Sent once, shortly after load.
  (() => {
    if (NODE) return;
    const detectLibraries = () => {
      const libs = [];
      const add = (name, version) => { if (typeof version === 'string' && version.length < 25) libs.push({ name, version }); };
      try {
        const jq = window.jQuery;
        add('jQuery', jq?.fn?.jquery);
        add('AngularJS', window.angular?.version?.full);
        if (typeof window._?.chunk === 'function') add('Lodash', window._.VERSION); // Underscore has no _.chunk
        add('Bootstrap', window.bootstrap?.Tooltip?.VERSION ?? jq?.fn?.tooltip?.Constructor?.VERSION);
        add('Handlebars', window.Handlebars?.VERSION);
        add('Moment.js', window.moment?.version);
        add('Vue', window.Vue?.version);
      } catch { /* never break the page */ }
      window.postMessage({ __siteHealthCheck: 'libs', libs }, '*');
    };
    const later = () => setTimeout(detectLibraries, 1000);
    if (document.readyState === 'complete') later();
    else window.addEventListener('load', later, { once: true });
  })();
})();
