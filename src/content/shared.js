// Isolated world, document_start (loaded right after ui.js): small helpers shared
// by the isolated content scripts, so each one doesn't carry its own copy.
// The isolated world's globals are invisible to the page.
(() => {
  if (globalThis.__shcShared) return;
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

  globalThis.__shcShared = Object.freeze({ IP_RE, regDomain });
})();
