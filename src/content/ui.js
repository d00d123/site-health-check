// Shared in-page warning UI for the isolated-world content scripts (page.js,
// guards.js). Loaded first in the same content-script entry, so they all share
// one closed Shadow DOM, one look, and one tooltip slot.
//
//   __shcUI.showTip(anchor, { title, items, nodes, dismiss, placement })
//   __shcUI.hideTip() / scheduleHide() / cancelHide() / isShowingFor(anchor)
//   __shcUI.banner(key, level, title, parts)
//   __shcUI.el(tag, className, text)
//
// All text is set with textContent: link text, hosts and clipboard previews are
// attacker-controlled.
(() => {
  if (globalThis.__shcUI || typeof document === 'undefined') return;

  const CSS = `
    .tip, .banner { box-sizing: border-box; pointer-events: auto; text-align: left;
      font: 12px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #f3f4f6;
      background: #111827; border: 1px solid #374151; border-radius: 10px; padding: 9px 11px;
      box-shadow: 0 10px 30px rgba(0,0,0,.35); }
    .tip { position: fixed; display: none; max-width: 340px; }
    .tip.show { display: block; }
    .banners { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); width: min(460px, calc(100vw - 24px));
      display: flex; flex-direction: column; gap: 8px; max-height: calc(100vh - 24px); overflow-y: auto; }
    .banner { border-left: 4px solid #ef4444; }
    .banner.warn { border-left-color: #f59e0b; }
    .brand { font-size: 10px; letter-spacing: .06em; text-transform: uppercase; color: #9ca3af; margin-bottom: 4px; }
    .title { font-weight: 650; font-size: 13px; margin-bottom: 2px; }
    .text { color: #e5e7eb; margin-top: 3px; }
    .dest { margin-bottom: 4px; }
    .dest .k { color: #9ca3af; margin-right: 6px; }
    .banner .k { color: #9ca3af; margin-top: 6px; }
    .v { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
    .code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; color: #fcd34d;
      background: #1f2937; border-radius: 6px; padding: 4px 6px; margin-top: 2px; }
    .w { position: relative; padding-left: 18px; margin-top: 3px; }
    .w::before { position: absolute; left: 0; font-weight: 700; }
    .w.fail { color: #fca5a5; } .w.fail::before { content: "✕"; }
    .w.warn { color: #fcd34d; } .w.warn::before { content: "!"; left: 4px; }
    .w.info { color: #93c5fd; } .w.info::before { content: "i"; left: 4px; }
    ul { margin: 4px 0 0; padding-left: 18px; color: #fca5a5; }
    hr { border: 0; border-top: 1px solid #374151; margin: 8px 0; }
    .result { margin-top: 6px; color: #d1d5db; }
    button { margin-top: 8px; font: inherit; color: #111827; background: #e5e7eb; border: 0; border-radius: 6px;
      padding: 3px 9px; cursor: pointer; }
    button:disabled { opacity: .6; cursor: default; }
    .actions { display: flex; flex-wrap: wrap; gap: 6px; }
    .actions button { margin-top: 8px; }
    button.act { background: #93c5fd; }
    .banner.info { border-left-color: #60a5fa; }
    button:focus-visible { outline: 2px solid #93c5fd; outline-offset: 2px; }
  `;

  let root = null, tip = null, banners = null, anchor = null, hideTimer = 0;
  const shownBanners = new Set();

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function ensure() {
    if (root?.host.isConnected) return;
    const host = document.createElement('div');
    host.style.cssText = 'all: initial; position: fixed; top: 0; left: 0; z-index: 2147483647; pointer-events: none;';
    root = host.attachShadow({ mode: 'closed' });
    const style = el('style');
    style.textContent = CSS;
    banners = el('div', 'banners');
    tip = el('div', 'tip');
    tip.setAttribute('role', 'tooltip');
    tip.addEventListener('mouseenter', () => clearTimeout(hideTimer));
    tip.addEventListener('mouseleave', () => scheduleHide());
    root.append(style, banners, tip);
    (document.body || document.documentElement).append(host);
  }

  function position(a, placement) {
    const r = a.getBoundingClientRect();
    tip.classList.add('show');
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    tip.style.left = `${Math.min(Math.max(8, r.left), window.innerWidth - tw - 8)}px`;
    const below = r.bottom + 6, above = r.top - th - 6;
    let top = placement === 'above' ? (above >= 8 ? above : below) : (below + th <= window.innerHeight - 8 ? below : above);
    tip.style.top = `${Math.max(8, top)}px`;
  }

  /**
   * Show the anchored tip. If it's already showing for the same anchor (e.g. a
   * password field that also sits in a form with hidden autofill fields), the
   * new warning is added below a divider instead of replacing the first one.
   */
  function showTip(a, { title, items = [], nodes = [], dismiss = false, placement = 'below' } = {}) {
    if (paused) return;
    ensure();
    clearTimeout(hideTimer);
    const merge = anchor === a && tip.classList.contains('show');
    if (merge) {
      tip.querySelectorAll('.dismiss').forEach((b) => b.remove());
      tip.append(el('hr'));
    } else {
      tip.replaceChildren(el('div', 'brand', 'Site Health Check'));
    }
    if (title) tip.append(el('div', 'title', title));
    for (const it of items) tip.append(el('div', `w ${it.level}`, it.text));
    tip.append(...nodes);
    if (dismiss || tip.dataset.dismiss === '1') {
      tip.dataset.dismiss = '1';
      const ok = el('button', 'dismiss', 'Got it');
      ok.addEventListener('click', (ev) => { ev.preventDefault(); ev.stopPropagation(); hideTip(); a.focus?.(); });
      tip.append(ok);
    }
    anchor = a;
    position(a, placement);
  }

  function hideTip() {
    clearTimeout(hideTimer);
    if (tip) { tip.classList.remove('show'); delete tip.dataset.dismiss; }
    anchor = null;
  }

  function scheduleHide(ms = 250) {
    clearTimeout(hideTimer);
    hideTimer = setTimeout(hideTip, ms);
  }

  const cancelHide = () => clearTimeout(hideTimer);
  const isShowingFor = (a) => anchor === a && !!tip?.classList.contains('show');

  /**
   * One banner per key, newest three kept. parts: [{ text } | { label, value }]
   * actions: [{ label, onClick }] buttons shown before Dismiss; each closes the banner.
   */
  // Paused sites (popup → "Pause on this site") get no banners or link tips.
  // shared.js runs right after this file, before the storage read resolves.
  let paused = false;
  const isPaused = (list) => Array.isArray(list) && list.includes(globalThis.__shcShared?.regDomain(location.hostname));
  const pausedReady = (async () => {
    try { paused = isPaused((await chrome.storage.local.get({ pausedSites: [] })).pausedSites); } catch { /* extension reloaded */ }
  })();
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !changes.pausedSites) return;
      paused = isPaused(changes.pausedSites.newValue);
      if (paused) { banners?.replaceChildren(); hideTip(); }
    });
  } catch { /* extension reloaded */ }
  function banner(...args) { pausedReady.then(() => { if (!paused) showBanner(...args); }); }

  function showBanner(key, level, title, parts = [], actions = []) {
    if (shownBanners.has(key)) return;
    shownBanners.add(key);
    ensure();
    while (banners.childElementCount >= 3) banners.firstElementChild.remove();
    const b = el('div', `banner ${level}`);
    b.setAttribute('role', level === 'info' ? 'status' : 'alert'); // info banners don't interrupt screen readers
    b.append(el('div', 'brand', 'Site Health Check'), el('div', 'title', title));
    for (const p of parts) {
      if (p.text) b.append(el('div', 'text', p.text));
      if (p.label) b.append(el('div', 'k', p.label), el('div', 'code', p.value));
    }
    const row = el('div', 'actions');
    for (const a of actions) {
      const btn = el('button', 'act', a.label);
      btn.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!ev.isTrusted) return; // only a real click, never one a page script dispatches
        b.remove();
        try { a.onClick(); } catch { /* ignore */ }
      });
      row.append(btn);
    }
    const ok = el('button', null, 'Dismiss');
    ok.addEventListener('click', (ev) => { ev.preventDefault(); ev.stopPropagation(); b.remove(); });
    row.append(ok);
    b.append(row);
    banners.append(b);
  }

  window.addEventListener('scroll', hideTip, { passive: true, capture: true });

  globalThis.__shcUI = Object.freeze({ el, showTip, hideTip, scheduleHide, cancelHide, isShowingFor, banner });
})();
