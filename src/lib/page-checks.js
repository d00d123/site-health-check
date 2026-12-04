// Checks on data collected from the page DOM by the content script
// (forms, links, mixed content). `page` is null when the content script
// hasn't run on this tab yet.

const RELOAD = 'Reload the page to run page checks.';

export function analyzeForms(page, urlString) {
  if (!page) return [{ id: 'forms', label: 'Login forms', status: 'unknown', detail: RELOAD }];
  const isHttps = new URL(urlString).protocol === 'https:';
  const forms = Array.isArray(page.forms) ? page.forms : [];
  const pw = page.passwordFields || 0;
  const checks = [];

  if (pw > 0 && !isHttps) {
    checks.push({
      id: 'password-http', label: 'Password field on an unencrypted page', status: 'fail', critical: true, penalty: 50,
      detail: 'Anything typed here can be read by anyone on the same network.', fix: 'Serve this page over HTTPS.',
    });
  }

  const insecure = forms.filter((f) => f.insecure);
  if (insecure.length) {
    checks.push({
      id: 'form-http', label: 'Form submits over HTTP', status: 'fail', critical: insecure.some((f) => f.hasPassword), penalty: 35,
      detail: `${insecure.length} form(s) on this HTTPS page send data to an unencrypted http:// address.`,
      fix: 'Change the form action to an https:// URL.',
    });
  }

  const cross = forms.filter((f) => f.hasPassword && f.crossSite);
  if (cross.length) {
    const hosts = [...new Set(cross.map((f) => f.actionHost))].join(', ');
    checks.push({
      id: 'password-cross-site', label: 'Password sent to another site', status: 'warn', penalty: 20,
      detail: `The login form submits to ${hosts}. That's normal for single sign-on, but a red flag on a lookalike site.`,
    });
  }

  if (!checks.length) {
    checks.push({
      id: 'forms', label: 'Login forms', status: 'pass',
      detail: pw ? `${pw} password field(s), submitted securely to this site.` : 'No password fields on this page.',
    });
  }
  return checks;
}

export function analyzeMixedContent(page, urlString) {
  if (!page) return [{ id: 'mixed', label: 'Mixed content', status: 'unknown', detail: RELOAD }];
  if (new URL(urlString).protocol !== 'https:') {
    return [{ id: 'mixed', label: 'Mixed content', status: 'info', detail: 'Only applies to HTTPS pages.' }];
  }
  const count = page.mixedContent?.count || 0;
  if (!count) return [{ id: 'mixed', label: 'Mixed content', status: 'pass', detail: 'All page resources load over HTTPS.' }];
  return [{
    id: 'mixed', label: 'Mixed content', status: 'warn', penalty: 12,
    detail: `${count} resource(s) load over plain HTTP: ${(page.mixedContent.examples || []).join(', ')}`,
    fix: 'Load every script, image and frame over https://, or add CSP upgrade-insecure-requests.',
  }];
}

const LINK_RULES = [
  { code: 'mismatch', label: 'Misleading link text', status: 'fail', penalty: 30, detail: (n) => `${n} link(s) show one web address but go to another.` },
  { code: 'userinfo', label: 'Links using the "@" trick', status: 'fail', penalty: 30, detail: (n) => `${n} link(s) hide their real destination behind "@".` },
  { code: 'data', label: 'data: links', status: 'fail', penalty: 25, detail: (n) => `${n} link(s) open an embedded data: document, a common way to slip past filters.` },
  { code: 'punycode', label: 'Internationalized domain links', status: 'warn', penalty: 12, detail: (n) => `${n} link(s) go to xn-- (punycode) domains that may use lookalike characters.` },
  { code: 'ip', label: 'Links to raw IP addresses', status: 'warn', penalty: 10, detail: (n) => `${n} link(s) point to a numeric IP address.` },
  { code: 'http', label: 'Unencrypted links', status: 'info', detail: (n) => `${n} link(s) go to http:// pages.` },
  { code: 'shortener', label: 'Shortened links', status: 'info', detail: (n) => `${n} link(s) use a URL shortener that hides the destination. Hover one to reveal it.` },
  { code: 'javascript', label: 'javascript: links', status: 'info', detail: (n) => `${n} link(s) run JavaScript instead of opening a page. Common on older sites and usually harmless.` },
];

export function analyzeLinks(page) {
  if (!page) return [{ id: 'links', label: 'Links', status: 'unknown', detail: RELOAD }];
  const links = page.links || {};
  const counts = links.counts || {};
  const checks = [];

  for (const rule of LINK_RULES) {
    const n = counts[rule.code] || 0;
    if (!n) continue;
    let detail = rule.detail(n);
    if (rule.code === 'mismatch' && links.mismatched?.length) {
      detail += ' ' + links.mismatched.slice(0, 3).map((m) => `"${m.text}" → ${m.host}`).join(' · ');
    } else if (links.examples?.[rule.code]) {
      detail += ` Example: ${links.examples[rule.code]}`;
    }
    checks.push({ id: `link-${rule.code}`, label: rule.label, status: rule.status, penalty: rule.penalty, detail });
  }

  const risky = checks.filter((c) => c.status !== 'info').length;
  checks.push({
    id: 'links-scanned', label: risky ? `${links.total || 0} links scanned` : 'No risky links',
    status: risky ? 'info' : 'pass',
    detail: `Checked ${links.total || 0} links for misleading text, hidden destinations, lookalike domains and unsafe schemes.`,
  });
  return checks;
}
