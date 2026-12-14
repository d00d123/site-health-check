// Isolated world, document_start (loaded after psl.js and ui.js): small helpers shared
// by the isolated content scripts, so each one doesn't carry its own copy.
// The isolated world's globals are invisible to the page.
(() => {
  if (globalThis.__shcShared) return;
  const PSL = globalThis.__shcPSL; // src/lib/psl.js, loaded just before this file
  const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

  /** "login.shop.example.co.uk" -> "example.co.uk", "evil.onrender.com" stays as is */
  function regDomain(host) {
    const h = String(host || '').toLowerCase().replace(/\.$/, '');
    if (IP_RE.test(h) || h.startsWith('[')) return h;
    return PSL.registrable(h); // full Public Suffix List, from src/lib/psl.js
  }

  globalThis.__shcShared = Object.freeze({ IP_RE, regDomain });
})();
