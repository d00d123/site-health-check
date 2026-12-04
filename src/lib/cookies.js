// Cookie flag checks. Input is the array returned by chrome.cookies.getAll().
// Only cookie *names* are ever shown — never values.

const SESSION_RE = /sess|sid|token|auth|jwt|login|remember/i;
const CSRF_RE = /csrf|xsrf/i; // often meant to be readable by JS (double-submit pattern)

export const isSessionCookie = (c) => SESSION_RE.test(c.name) && !CSRF_RE.test(c.name);

function nameList(cookies, max = 5) {
  const names = cookies.slice(0, max).map((c) => c.name);
  return names.join(', ') + (cookies.length > max ? ` +${cookies.length - max} more` : '');
}

export function analyzeCookies(cookies, urlString) {
  if (!cookies) {
    return [{ id: 'cookies', label: 'Cookies', status: 'unknown', detail: 'Couldn\'t read cookies for this page.' }];
  }
  if (cookies.length === 0) {
    return [{ id: 'cookies', label: 'Cookies', status: 'pass', detail: 'This page has no cookies.' }];
  }
  const isHttps = new URL(urlString).protocol === 'https:';
  const n = cookies.length;
  const checks = [];

  // Secure flag
  const notSecure = cookies.filter((c) => !c.secure);
  if (!isHttps) {
    checks.push({ id: 'cookie-secure', label: 'Secure flag', status: 'info', detail: 'This page isn\'t HTTPS, so cookies are sent unencrypted anyway.' });
  } else if (notSecure.length === 0) {
    checks.push({ id: 'cookie-secure', label: 'Secure flag', status: 'pass', detail: `All ${n} cookies are only sent over HTTPS.` });
  } else {
    const sessionish = notSecure.some(isSessionCookie);
    checks.push({
      id: 'cookie-secure', label: 'Secure flag', status: sessionish ? 'fail' : 'warn', penalty: sessionish ? 30 : 10,
      detail: `${notSecure.length} of ${n} cookies can also be sent over plain HTTP: ${nameList(notSecure)}`,
      fix: 'Set-Cookie: name=value; Secure',
    });
  }

  // HttpOnly on session-like cookies
  const sessionCookies = cookies.filter(isSessionCookie);
  const exposed = sessionCookies.filter((c) => !c.httpOnly);
  if (sessionCookies.length === 0) {
    checks.push({ id: 'cookie-httponly', label: 'HttpOnly on session cookies', status: 'info', detail: 'No session-style cookie names found.' });
  } else if (exposed.length === 0) {
    checks.push({ id: 'cookie-httponly', label: 'HttpOnly on session cookies', status: 'pass', detail: `${sessionCookies.length} session cookie(s), all hidden from JavaScript.` });
  } else {
    checks.push({
      id: 'cookie-httponly', label: 'HttpOnly on session cookies', status: 'fail', penalty: 25,
      detail: `JavaScript can read these, so an XSS bug could steal them: ${nameList(exposed)}`,
      fix: 'Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax',
    });
  }

  // SameSite
  const none = cookies.filter((c) => c.sameSite === 'no_restriction');
  if (none.length === 0) {
    checks.push({ id: 'cookie-samesite', label: 'SameSite', status: 'pass', detail: 'No cookies are sent along with requests from other sites.' });
  } else {
    const sessionish = none.some(isSessionCookie);
    checks.push({
      id: 'cookie-samesite', label: 'SameSite', status: 'warn', penalty: sessionish ? 15 : 5,
      detail: `${none.length} cookie(s) use SameSite=None and are sent along with requests from other sites${sessionish ? ', including session cookies (CSRF risk)' : ''}: ${nameList(none)}`,
      fix: 'Use SameSite=Lax (or Strict) unless the cookie truly has to work across sites.',
    });
  }
  return checks;
}

/**
 * URL that chrome.cookies.remove() needs to target a cookie: scheme from the
 * Secure flag, host from the cookie's domain (leading dot stripped), and its path.
 */
export function cookieRemovalUrl(c) {
  const host = String(c.domain ?? '').replace(/^\./, '');
  const path = String(c.path || '/');
  return `${c.secure ? 'https' : 'http'}://${host}${path.startsWith('/') ? path : `/${path}`}`;
}
