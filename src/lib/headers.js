// HTTP response header checks (transport security, CSP, clickjacking, etc.).
import { isLocalHost } from './domain.js';

/** Parse a CSP header into Map<directive, string[]>. First occurrence wins, per spec. */
export function parseCsp(value) {
  const map = new Map();
  for (const part of String(value || '').split(/[;,]/)) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name && !map.has(name.toLowerCase())) map.set(name.toLowerCase(), sources.map((s) => s.toLowerCase()));
  }
  return map;
}

export function cspWeaknesses(csp) {
  const issues = [];
  const scriptSrc = csp.get('script-src') ?? csp.get('default-src');
  if (!scriptSrc) {
    issues.push('No script-src or default-src, so scripts can load from anywhere.');
    return issues;
  }
  const hasNonceOrHash = scriptSrc.some((s) => /^'(nonce|sha256|sha384|sha512)-/.test(s));
  if (scriptSrc.includes("'unsafe-inline'") && !hasNonceOrHash) {
    issues.push("'unsafe-inline' lets injected inline scripts run (defeats most XSS protection).");
  }
  if (scriptSrc.includes("'unsafe-eval'")) issues.push("'unsafe-eval' allows eval() and similar.");
  const broad = scriptSrc.filter((s) => s === '*' || s === 'http:' || s === 'https:' || s === 'data:');
  if (broad.length) issues.push(`Overly broad script sources: ${broad.join(' ')}`);
  return issues;
}

export function analyzeHeaders(headers, urlString) {
  if (!headers) {
    return [{
      id: 'headers', label: 'Response headers', status: 'unknown',
      detail: 'Couldn\'t read this page\'s headers. Reload the page and open the popup again.',
    }];
  }
  const url = new URL(urlString);
  const isHttps = url.protocol === 'https:';
  const local = isLocalHost(url.hostname);
  const h = (name) => headers[name] ?? null;
  const checks = [];

  // 1. HTTPS
  checks.push(isHttps
    ? { id: 'https', label: 'HTTPS', status: 'pass', detail: 'The connection is encrypted.' }
    : local
      ? { id: 'https', label: 'HTTPS', status: 'info', detail: 'Local address served over HTTP (fine for development).' }
      : {
        id: 'https', label: 'HTTPS', status: 'fail', safetyCap: 74, penalty: 40, // caps Safety at C; a password form on HTTP is critical separately
        detail: 'This page is not encrypted. Anyone on the network can read or change it.',
        fix: 'Serve the site over HTTPS and redirect all HTTP requests to HTTPS.',
      });

  // 2. HSTS
  const hsts = h('strict-transport-security');
  if (!isHttps) {
    checks.push({ id: 'hsts', label: 'HSTS', status: 'info', detail: 'Only applies to HTTPS sites.' });
  } else if (!hsts) {
    checks.push({
      id: 'hsts', label: 'HSTS (Strict-Transport-Security)', status: 'fail', penalty: 20,
      detail: 'Without HSTS, the first visit can be downgraded to HTTP by an attacker on the network.',
      fix: 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
    });
  } else {
    const maxAge = Number((/max-age=(\d+)/i.exec(hsts) || [])[1] || 0);
    const extras = [/includesubdomains/i.test(hsts) && 'includeSubDomains', /preload/i.test(hsts) && 'preload'].filter(Boolean);
    checks.push(maxAge >= 15552000
      ? { id: 'hsts', label: 'HSTS (Strict-Transport-Security)', status: 'pass', detail: `max-age ${Math.round(maxAge / 86400)} days${extras.length ? ', ' + extras.join(', ') : ''}.` }
      : {
        id: 'hsts', label: 'HSTS (Strict-Transport-Security)', status: 'warn', penalty: 8,
        detail: `max-age is only ${Math.round(maxAge / 86400)} days. At least 180 days is recommended.`,
        fix: 'Strict-Transport-Security: max-age=63072000; includeSubDomains',
      });
  }

  // 3. Content-Security-Policy
  const cspValue = h('content-security-policy');
  const csp = parseCsp(cspValue);
  if (!cspValue) {
    const reportOnly = h('content-security-policy-report-only');
    checks.push({
      id: 'csp', label: 'Content-Security-Policy', status: 'fail', penalty: 20,
      detail: reportOnly
        ? 'A report-only policy is set but not enforced, so XSS is not blocked yet.'
        : 'No CSP, so an XSS bug can load and run any script.',
      fix: "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{random}'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    });
  } else {
    const issues = cspWeaknesses(csp);
    checks.push(issues.length
      ? {
        id: 'csp', label: 'Content-Security-Policy', status: 'warn', penalty: 10, detail: issues.join(' '),
        fix: "Replace 'unsafe-inline' with nonces or hashes, and limit script sources to specific origins.",
      }
      : { id: 'csp', label: 'Content-Security-Policy', status: 'pass', detail: 'Enforced, with no obvious weaknesses in script-src.' });
  }

  // 4. Clickjacking
  const xfo = (h('x-frame-options') || '').toLowerCase();
  const frameAncestors = csp.get('frame-ancestors');
  if (frameAncestors && !frameAncestors.includes('*')) {
    checks.push({ id: 'clickjacking', label: 'Clickjacking protection', status: 'pass', detail: `CSP frame-ancestors ${frameAncestors.join(' ')}` });
  } else if (xfo.includes('deny') || xfo.includes('sameorigin')) {
    checks.push({ id: 'clickjacking', label: 'Clickjacking protection', status: 'pass', detail: `X-Frame-Options: ${xfo.toUpperCase()}` });
  } else {
    checks.push({
      id: 'clickjacking', label: 'Clickjacking protection', status: 'warn', penalty: 12,
      detail: 'Other sites can load this page in a hidden frame and trick you into clicking things.',
      fix: "Content-Security-Policy: frame-ancestors 'self'   (or X-Frame-Options: DENY)",
    });
  }

  // 5. MIME sniffing
  checks.push((h('x-content-type-options') || '').toLowerCase().includes('nosniff')
    ? { id: 'nosniff', label: 'X-Content-Type-Options', status: 'pass', detail: 'nosniff' }
    : {
      id: 'nosniff', label: 'X-Content-Type-Options', status: 'warn', penalty: 8,
      detail: 'Browsers may "sniff" files and run uploaded content as a script.', fix: 'X-Content-Type-Options: nosniff',
    });

  // 6. Referrer-Policy
  const rp = (h('referrer-policy') || '').toLowerCase();
  if (!rp) {
    checks.push({
      id: 'referrer', label: 'Referrer-Policy', status: 'warn', penalty: 4,
      detail: 'Not set. Modern browsers default to strict-origin-when-cross-origin, but setting it explicitly is safer.',
      fix: 'Referrer-Policy: strict-origin-when-cross-origin',
    });
  } else if (/unsafe-url|no-referrer-when-downgrade/.test(rp)) {
    checks.push({
      id: 'referrer', label: 'Referrer-Policy', status: 'warn', penalty: 8,
      detail: `"${rp}" sends full URLs (which can include tokens) to other sites.`, fix: 'Referrer-Policy: strict-origin-when-cross-origin',
    });
  } else {
    checks.push({ id: 'referrer', label: 'Referrer-Policy', status: 'pass', detail: rp });
  }

  // 7. Permissions-Policy
  checks.push(h('permissions-policy')
    ? { id: 'permissions', label: 'Permissions-Policy', status: 'pass', detail: 'Restricts access to powerful browser features.' }
    : {
      id: 'permissions', label: 'Permissions-Policy', status: 'warn', penalty: 4,
      detail: 'Not set. Embedded scripts can ask for camera, microphone, location and other features.',
      fix: 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
    });

  // 8. Information disclosure
  const leaks = [];
  const server = h('server');
  if (server && /\d/.test(server)) leaks.push(`Server: ${server}`);
  for (const name of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']) {
    if (h(name)) leaks.push(`${name}: ${h(name)}`);
  }
  checks.push(leaks.length
    ? {
      id: 'disclosure', label: 'Software version disclosure', status: 'warn', penalty: 4,
      detail: `Shows attackers which software versions to target: ${leaks.join(' · ')}`,
      fix: 'Remove X-Powered-By and strip version numbers from the Server header.',
    }
    : { id: 'disclosure', label: 'Software version disclosure', status: 'pass', detail: 'No version numbers in the headers.' });

  return checks;
}
