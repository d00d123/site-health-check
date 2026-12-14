// End-to-end test: loads the real unpacked extension into headless Chrome and
// checks the reports it builds for the demo pages.
//
//   npm run e2e            (needs Google Chrome or Brave installed; no npm deps)
//
// It starts a throwaway HTTP server for the project folder, launches Chrome with
// a temporary profile, talks to it over the DevTools protocol (pipe transport,
// which is what allows Extensions.loadUnpacked), then shuts everything down.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, existsSync, readFileSync, statSync, writeFileSync, cpSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const BROWSERS = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
].filter(Boolean);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- Static server (plus a fake risky download) ------------------------------
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png' };
function startServer() {
  const server = createServer((req, res) => {
    const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    const dl = { '/download/invoice.pdf.exe': 'application/octet-stream', '/download/setup.dmg': 'application/x-apple-diskimage' }[path];
    if (dl) {
      // Stream slowly (like a real download) so the guard has time to pause it.
      res.writeHead(200, { 'Content-Type': dl, 'Content-Length': 40 * 64_000, 'Content-Disposition': `attachment; filename="${path.split('/').pop()}"` });
      let sent = 0;
      const timer = setInterval(() => {
        if (res.destroyed || sent++ >= 40) { clearInterval(timer); return res.end(); }
        res.write(Buffer.alloc(64_000));
      }, 150);
      return;
    }
    const file = resolve(ROOT, `.${path}`);
    if (!file.startsWith(ROOT + sep) || !existsSync(file) || statSync(file).isDirectory()) {
      res.writeHead(404); return res.end('not found');
    }
    res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream' });
    res.end(readFileSync(file));
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r(server)));
}

// ---- DevTools protocol over --remote-debugging-pipe ------------------------
function connect(child) {
  let nextId = 1, buf = '';
  const pending = new Map();
  const listeners = [];
  child.stdio[4].on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let i;
    while ((i = buf.indexOf('\0')) !== -1) {
      const msg = JSON.parse(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (msg.id && pending.has(msg.id)) {
        const { resolve: ok, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        msg.error ? reject(new Error(`${msg.error.message} ${msg.error.data ?? ''}`)) : ok(msg.result);
      } else listeners.forEach((fn) => fn(msg));
    }
  });
  const send = (method, params = {}, sessionId) => new Promise((ok, reject) => {
    const id = nextId++;
    pending.set(id, { resolve: ok, reject });
    child.stdio[3].write(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`);
  });
  return { send, onEvent: (fn) => listeners.push(fn) };
}

async function evaluate(cdp, sessionId, expression) {
  const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
  return r.result.value;
}

// Headless Chrome runs as its own process group (spawned detached), so stopping
// it can take every helper process with it. Killing only the main process left
// renderer and GPU helpers running, still writing into the profile.
function signalBrowser(child, sig) {
  try { process.kill(-child.pid, sig); } catch { try { child.kill(sig); } catch { /* already gone */ } }
}

async function stopBrowser(child) {
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((r) => child.once('exit', r));
    signalBrowser(child, 'SIGTERM');
    await Promise.race([exited, sleep(5000)]);
  }
  signalBrowser(child, 'SIGKILL'); // any helper still alive
  await sleep(200);
}

/** Delete the temporary profile; a cleanup problem only warns, it never fails the run. */
async function removeProfile(dir) {
  for (let i = 0; i < 10; i++) {
    try { rmSync(dir, { recursive: true, force: true }); return; } catch { await sleep(300); }
  }
  console.warn(`warning: could not delete ${dir}`);
}

/** Ctrl-C: the detached browser doesn't get the terminal's signal, so stop it here. */
function stopBrowserOnInterrupt(child, dir) {
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.once(sig, () => {
      signalBrowser(child, 'SIGKILL');
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
      process.exit(130);
    });
  }
}

// ---- Test runner -------------------------------------------------------------
const results = [];
function check(name, ok, info = '') {
  results.push({ name, ok: !!ok });
  console.log(`${ok ? '  ✔' : '  ✖'} ${name}${!ok && info ? `\n      ${info}` : ''}`);
}

async function main() {
  const browser = BROWSERS.find((p) => existsSync(p));
  if (!browser) { console.log('No Chrome/Brave found; set CHROME_PATH. Skipping e2e.'); return 0; }

  const server = await startServer();
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = mkdtempSync(join(tmpdir(), 'shc-e2e-'));
  const child = spawn(browser, [
    '--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
    `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-search-engine-choice-screen', '--window-size=1280,900', 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'], detached: process.platform !== 'win32' });
  stopBrowserOnInterrupt(child, profile);
  const cdp = connect(child);

  try {
    console.log(`Browser: ${browser.split('/').pop()}  ·  server: ${origin}`);
    const { id: extId } = await cdp.send('Extensions.loadUnpacked', { path: ROOT });
    check('extension loads', !!extId);

    const downloadDir = join(profile, 'downloads');
    await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir, eventsEnabled: true }).catch(() => {});

    // An extension page gives us chrome.* access to drive and inspect the extension.
    const open = async (url) => (await cdp.send('Target.createTarget', { url })).targetId;
    const attach = async (targetId) => (await cdp.send('Target.attachToTarget', { targetId, flatten: true })).sessionId;
    const extPage = await attach(await open(`chrome-extension://${extId}/src/popup/popup.html`));
    await sleep(500);
    const ext = (expr) => evaluate(cdp, extPage, expr);
    const reportFor = (urlPart) => ext(`(async () => {
      const tabs = await chrome.tabs.query({});
      const t = tabs.find((t) => (t.url || '').includes(${JSON.stringify(urlPart)}));
      if (!t) return { error: 'tab not found' };
      const r = await chrome.runtime.sendMessage({ type: 'getReport', tabId: t.id });
      r.badge = await chrome.action.getBadgeText({ tabId: t.id });
      return r;
    })()`);
    let lastTargets = [];
    const targetInfosFor = (part) => lastTargets.find((t) => t.url.includes(part))?.targetId;
    const findCheck = (r, id) => r.sections?.flatMap((s) => s.checks).find((c) => c.id === id);
    // Poll instead of sleeping a fixed time: a slow CI machine gets longer, a fast one finishes sooner.
    // Returns the last value either way, so a check that never settles still fails with its details.
    const waitFor = async (get, ready, timeoutMs = 20000) => {
      const end = Date.now() + timeoutMs;
      let v;
      do { v = await get().catch(() => null); if (v && ready(v)) return v; await sleep(500); } while (Date.now() < end);
      return v;
    };

    // Wake the background service worker and wait until it answers, so its webRequest
    // listeners are registered before the first page loads. On a slow machine the first
    // navigation could otherwise happen before them: no headers, so no history entry.
    await waitFor(() => ext(`chrome.runtime.sendMessage({ type: 'getReport', tabId: -1 }).then(() => true, () => true)`), (ok) => ok === true, 15000);

    // 1. Main demo page
    await open(`${origin}/test/demo/index.html`);
    // load + library detection (1 s) + rescan (2 s): wait until the late results are in
    const r1 = await waitFor(() => reportFor('/test/demo/index.html'),
      (r) => r.sections && findCheck(r, 'libraries')?.status === 'fail' && findCheck(r, 'link-mismatch')?.status === 'fail' && r.history?.visits?.length);
    lastTargets = (await cdp.send('Target.getTargets')).targetInfos;
    check('report builds for demo page', r1 && !r1.error && r1.sections?.length >= 6, JSON.stringify(r1).slice(0, 200));
    check('badge shows a verdict symbol', /^[✓!✕]↓?$/.test(r1.badge ?? ''), `badge=${r1.badge}`);
    check('misleading link text detected', findCheck(r1, 'link-mismatch')?.status === 'fail');
    check('password sent to another site detected', findCheck(r1, 'password-cross-site')?.status === 'warn');
    check('outdated jQuery detected (MAIN world → background)', findCheck(r1, 'libraries')?.status === 'fail');
    check('fake AWS key detected', findCheck(r1, 'secrets')?.status === 'fail');
    check('CDN script without SRI detected', findCheck(r1, 'sri')?.status === 'warn');
    check('history recorded', !!r1.history?.visits?.length);
    check('report has a Safety verdict, Security setup grade and Tracking level', ['safe', 'caution', 'danger'].includes(r1.verdict?.key) && /^[A-F?]$/.test(r1.setup?.grade) && !!r1.tracking?.label && !!r1.summary, JSON.stringify({ verdict: r1.verdict?.key, setup: r1.setup, tracking: r1.tracking, summary: r1.summary }));
    check('badge symbol matches the verdict', (r1.badge ?? '').startsWith(r1.verdict?.badge));
    check('top issues summarised (max 3)', r1.topIssues?.length > 0 && r1.topIssues.length <= 3);

    // Shared in-page UI: hovering a risky link and focusing the password field use one Shadow DOM host.
    const demoPage = await attach(targetInfosFor('/test/demo/index.html'));
    const hosts = await waitFor(() => evaluate(cdp, demoPage, `(async () => {
      const link = [...document.querySelectorAll('a')].find((a) => a.textContent.trim() === 'paypal.com');
      link.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }));
      await new Promise((r) => setTimeout(r, 450));
      document.querySelector('input[type=password]').focus();
      await new Promise((r) => setTimeout(r, 400));
      return [...document.documentElement.querySelectorAll('div')].filter((d) => d.shadowRoot === null && d.style.zIndex === '2147483647').length;
    })()`), (n) => n >= 1, 8000);
    check('page.js and guards.js share one warning layer', hosts === 1, `overlay hosts: ${hosts}`);

    // 2. In-page guards page
    const guardsPage = await attach(await open(`${origin}/test/demo/guards.html`));
    await sleep(2500);
    await evaluate(cdp, guardsPage, "document.getElementById('open-bitb').click()"); // shows the fake pop-up
    // the guard rescans at most every 2 s
    const r2 = await waitFor(() => reportFor('/test/demo/guards.html'), (r) => findCheck(r, 'bitb')?.status === 'fail');
    check('fake login pop-up (browser-in-the-browser) detected', findCheck(r2, 'bitb')?.status === 'fail', JSON.stringify(findCheck(r2, 'bitb')));
    check('hidden autofill fields detected', ['warn', 'fail'].includes(findCheck(r2, 'autofill-hidden')?.status), JSON.stringify(findCheck(r2, 'autofill-hidden')));

    // 2b. Content-based brand impersonation (demo opts in via <meta name="shc-demo" content="brand-test">)
    const brandPage = await attach(await open(`${origin}/test/demo/brand.html`));
    // DOMContentLoaded scan + rescan ~2 s after load
    const rb = await waitFor(() => reportFor('/test/demo/brand.html'), (r) => findCheck(r, 'brand-impersonation')?.status === 'fail');
    const bc = findCheck(rb, 'brand-impersonation');
    check('fake brand login page detected (critical)', bc?.status === 'fail' && bc.critical, JSON.stringify(bc));
    check('fake brand login page caps Safety at F', rb.safety?.grade === 'F', JSON.stringify(rb.safety));
    const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true }, brandPage);
    const texts = [];
    (function walk(n) { if (n.nodeType === 3) texts.push(n.nodeValue); for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) walk(c); })(root);
    check('brand impersonation banner shown', texts.some((t) => t.includes('This page is pretending to be PayPal')));
    check('no brand-impersonation false positive on the main demo page', !['fail', 'warn'].includes(findCheck(r1, 'brand-impersonation')?.status));

    // 3. Block mode: impersonation domain redirects to the warning page
    const blockTarget = await open('https://paypal.com.secure-login.invalid/signin');
    await sleep(1500);
    const { targetInfos } = await cdp.send('Target.getTargets');
    const blocked = targetInfos.find((t) => t.targetId === blockTarget);
    check('block mode shows warning page', blocked?.url.includes('/src/warning/warning.html'), blocked?.url);

    // 4. Download guard: high-risk file is paused, ordinary installer is not
    const dl = async (path) => {
      await open(`${origin}${path}`);
      await sleep(2500);
      return ext(`chrome.downloads.search({ query: [${JSON.stringify(path.split('/').pop())}] })`);
    };
    const risky = await dl('/download/invoice.pdf.exe');
    const r = risky[0];
    check('double-extension download is paused', r && (r.paused || r.state === 'interrupted'), JSON.stringify(r && { state: r.state, paused: r.paused, filename: r.filename }));
    const normal = (await dl('/download/setup.dmg'))[0];
    check('ordinary installer download is not paused', normal && !normal.paused, JSON.stringify(normal && { state: normal.state, paused: normal.paused }));

    // 4b. Formjacking: simulated skimmer beacons the card number to skimmer.invalid
    const fjTarget = await open(`${origin}/test/demo/formjack.html`);
    await sleep(2500);
    const fjPage = await attach(fjTarget);
    const fj0 = findCheck(await reportFor('/test/demo/formjack.html'), 'formjacking');
    check('formjacking passes before typing', fj0?.status === 'pass', JSON.stringify(fj0));
    await evaluate(cdp, fjPage, `document.getElementById('cc-number').focus()`);
    await cdp.send('Input.insertText', { text: '4111 1111 1111 1111' }, fjPage);
    await sleep(1500);
    const fj = findCheck(await reportFor('/test/demo/formjack.html'), 'formjacking');
    check('card skimmer detected (critical, names destination)',
      fj?.status === 'fail' && fj.critical && /skimmer\.invalid/.test(fj.detail), JSON.stringify(fj));

    // 4c. Security Toolkit: defanged input, domain-only sharing, local file fingerprint
    const tk = await attach(await open(`chrome-extension://${extId}/src/toolkit/toolkit.html?q=${encodeURIComponent('hxxps://evil[.]example[.]com/reset?token=SECRET123')}`));
    await sleep(800);
    const tkState = await evaluate(cdp, tk, `({
      type: document.getElementById('detected-type').textContent,
      links: [...document.querySelectorAll('#results a.service')].map((a) => a.href),
    })`);
    check('toolkit recognises a defanged web address', tkState.type === 'Web address', JSON.stringify(tkState.type));
    check('toolkit offers 8+ lookups, sharing only the domain', tkState.links.length >= 8 && tkState.links.every((h) => !h.includes('SECRET123')),
      `${tkState.links.length} links`);
    const sample = join(profile, 'invoice.pdf.exe');
    writeFileSync(sample, 'Site Health Check e2e sample file\n');
    const { root: tkRoot } = await cdp.send('DOM.getDocument', {}, tk);
    const { nodeId: fileInput } = await cdp.send('DOM.querySelector', { nodeId: tkRoot.nodeId, selector: '#file' }, tk);
    await cdp.send('DOM.setFileInputFiles', { nodeId: fileInput, files: [sample] }, tk);
    await sleep(800);
    const fileState = await evaluate(cdp, tk, `({
      sha256: document.querySelector('#file-result dd.mono')?.textContent,
      warned: !!document.querySelector('#file-result .verdict.danger'),
      vt: [...document.querySelectorAll('#file-result a.service')].some((a) => a.href.includes('virustotal.com/gui/file/')),
    })`);
    const expected = createHash('sha256').update(readFileSync(sample)).digest('hex');
    check('toolkit fingerprints a file locally (SHA-256 matches)', fileState.sha256 === expected, JSON.stringify(fileState));
    check('toolkit flags a double-extension file and offers hash lookups', fileState.warned && fileState.vt);

    // 4d. The popup always offers the Security Toolkit (here opened as a tab, so it shows "Not a website")
    const popupTk = await evaluate(cdp, extPage, `(() => { const b = document.getElementById('open-toolkit'); return !!b && !b.disabled && b.offsetHeight > 0; })()`);
    check('popup shows the Security Toolkit button', popupTk);

    // 4e. Clear cookies for this site
    const cookieTab = await attach(await open(`${origin}/test/demo/index.html?cookies`));
    await sleep(1200);
    await evaluate(cdp, cookieTab, `document.cookie = 'session_id=abc; path=/'; document.cookie = 'prefs=dark; path=/test'; document.cookie.length`);
    const cookieResult = await ext(`(async () => {
      const [t] = await chrome.tabs.query({ url: '*://127.0.0.1/test/demo/index.html?cookies' });
      const before = await chrome.runtime.sendMessage({ type: 'siteCookies', tabId: t.id });
      const cleared = await chrome.runtime.sendMessage({ type: 'clearSiteData', tabId: t.id, includeStorage: false });
      const after = await chrome.runtime.sendMessage({ type: 'siteCookies', tabId: t.id });
      return { before, cleared, after };
    })()`);
    check('clear cookies finds the site\'s cookies', cookieResult.before?.count >= 2, JSON.stringify(cookieResult.before));
    check('clear cookies removes them all', cookieResult.cleared?.removed >= 2 && cookieResult.cleared.failed === 0 && cookieResult.after?.count === 0,
      JSON.stringify(cookieResult));

    // 4f. Link unwrapper: Safe Links wrapping Proofpoint wrapping a lookalike
    const wrapped = 'https://nam02.safelinks.protection.outlook.com/?url=' + encodeURIComponent('https://urldefense.proofpoint.com/v2/url?u=https-3A__paypa1-2Dsecure.example_login&d=x') + '&data=1';
    const uwTk = await attach(await open(`chrome-extension://${extId}/src/toolkit/toolkit.html?q=${encodeURIComponent(wrapped)}`));
    await sleep(800);
    const uw = await evaluate(cdp, uwTk, `({
      final: document.querySelector('#unwrapped .uw-final')?.textContent,
      title: document.querySelector('#unwrapped .uw-title')?.textContent,
      vt: [...document.querySelectorAll('#results a.service')].find((a) => a.href.includes('virustotal'))?.href,
    })`);
    check('toolkit unwraps nested Safe Links + Proofpoint', uw.final === 'https://paypa1-secure.example/login' && /Safe Links → Proofpoint/.test(uw.title ?? ''), JSON.stringify(uw));
    check('toolkit lookups target the real destination', (uw.vt ?? '').includes('paypa1-secure.example'), uw.vt);
    // Right-click "Check this link" opens the toolkit (covered by the checks above)

    // 4g. Clear site data: without the optional permission, cookies go and storage is reported as skipped
    const noPerm = await ext(`(async () => {
      const [t] = await chrome.tabs.query({ url: '*://127.0.0.1/test/demo/index.html?cookies' });
      return chrome.runtime.sendMessage({ type: 'clearSiteData', tabId: t.id, includeStorage: true });
    })()`);
    check('clear site data without permission: clears cookies, skips storage', noPerm?.storage === 'no-permission' && noPerm.failed === 0, JSON.stringify(noPerm));

    // With the permission (a temporary copy where browsingData is pre-granted, since headless can't click the prompt)
    const ext2Dir = join(profile, 'ext-with-browsingdata');
    for (const part of ['manifest.json', 'src', 'icons']) cpSync(join(ROOT, part), join(ext2Dir, part), { recursive: true });
    const m2 = JSON.parse(readFileSync(join(ext2Dir, 'manifest.json'), 'utf8'));
    m2.permissions = [...m2.permissions, 'browsingData'];
    m2.optional_permissions = (m2.optional_permissions || []).filter((p) => p !== 'browsingData');
    m2.content_scripts = []; // only its background and pages are needed here
    writeFileSync(join(ext2Dir, 'manifest.json'), JSON.stringify(m2));
    const { id: ext2Id } = await cdp.send('Extensions.loadUnpacked', { path: ext2Dir });
    const storeTab = await attach(await open(`${origin}/test/demo/index.html?storage`));
    await sleep(1000);
    await evaluate(cdp, storeTab, `localStorage.setItem('shc-e2e', 'secret'); document.cookie = 'sid=1; path=/'; localStorage.length`);
    const ext2Page = await attach(await open(`chrome-extension://${ext2Id}/src/options/options.html`));
    await sleep(600);
    const withPerm = await evaluate(cdp, ext2Page, `(async () => {
      const [t] = await chrome.tabs.query({ url: '*://127.0.0.1/test/demo/index.html?storage' });
      return chrome.runtime.sendMessage({ type: 'clearSiteData', tabId: t.id, includeStorage: true });
    })()`);
    check('clear site data with permission: reports stored data cleared', withPerm?.storage === 'cleared' && withPerm.removed >= 1, JSON.stringify(withPerm));
    await cdp.send('Page.reload', {}, storeTab);
    await sleep(1000);
    const leftover = await evaluate(cdp, storeTab, `localStorage.getItem('shc-e2e')`);
    check('clear site data with permission: local storage is really gone', leftover === null, `localStorage still has: ${leftover}`);
    const permUi = await evaluate(cdp, ext2Page, `document.getElementById('sitedata-status').textContent`);
    check('Settings shows the stored-data permission as on', /^On/.test(permUi), permUi);

    // 4h. Tracking codes are removed from page addresses
    const tracked = await open(`${origin}/test/demo/spam.html?utm_source=newsletter&fbclid=IwAR0example&keep=1`);
    await sleep(1200);
    const trackedUrl = (await cdp.send('Target.getTargets')).targetInfos.find((t) => t.targetId === tracked)?.url ?? '';
    check('tracking codes are stripped from the address', trackedUrl.endsWith('/test/demo/spam.html?keep=1'), trackedUrl);

    // Signed links keep their query untouched (the signature may cover it)
    const signed = await open(`${origin}/test/demo/spam.html?utm_source=newsletter&sig=abc123`);
    await sleep(1200);
    const signedUrl = (await cdp.send('Target.getTargets')).targetInfos.find((t) => t.targetId === signed)?.url ?? '';
    check('signed links keep their tracking codes', signedUrl.endsWith('?utm_source=newsletter&sig=abc123'), signedUrl);

    // 4i. Notification requests are held back
    const spamPage = await attach(tracked);
    const notif = await evaluate(cdp, spamPage, `Notification.requestPermission()`);
    await sleep(400);
    const spamTexts = async () => {
      const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true }, spamPage);
      const out = [];
      (function walk(n) { if (n.nodeType === 3) out.push(n.nodeValue); for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) walk(c); })(root);
      return out.join(' | ');
    };
    check('notification request is held back (page gets "default")', notif === 'default', String(notif));
    check('notification request on page load shows no banner', !/wants to send you notifications/.test(await spamTexts()));
    // After a real click (like the site's own "Turn on notifications" button), the banner offers Allow.
    for (const type of ['mousePressed', 'mouseReleased']) await cdp.send('Input.dispatchMouseEvent', { type, x: 5, y: 5, button: 'left', clickCount: 1 }, spamPage);
    await evaluate(cdp, spamPage, `Notification.requestPermission()`);
    await sleep(400);
    check('notification banner offers to allow the site', /wants to send you notifications/.test(await spamTexts()));

    // A page can't forge the "Blocked a pop-up → Open it anyway" banner without a real click
    await sleep(1600); // let the click above fall outside the 1.5 s gesture window
    await evaluate(cdp, spamPage, `window.postMessage({ __siteHealthCheck: 'spam', kind: 'popup-blocked', url: 'https://forged-banner.invalid/login' }, '*')`);
    await sleep(500);
    check('forged pop-up message shows no banner', !/forged-banner\.invalid/.test(await spamTexts()));

    // 4j. Pop-unders: a real click on plain text is blocked, a real click on a button is allowed
    const clickAt = async (selector) => {
      const box = await evaluate(cdp, spamPage, `(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.left + 20, y: r.top + r.height / 2 }; })()`);
      for (const type of ['mousePressed', 'mouseReleased']) {
        await cdp.send('Input.dispatchMouseEvent', { type, x: box.x, y: box.y, button: 'left', clickCount: 1 }, spamPage);
      }
      await sleep(500);
      return evaluate(cdp, spamPage, 'window.__lastPopup');
    };
    check('pop-under from a click on plain text is blocked', (await clickAt('#plain-text')) === 'blocked');
    check('pop-up blocked banner is shown', /Blocked a pop-up/.test(await spamTexts()));
    check('pop-up from a real button still opens', (await clickAt('#legit-popup')) === 'opened');

    // 4k. Forced redirect after a few seconds without interaction → warning page; instant hand-off → allowed
    const timed = await open(`${origin}/test/demo/redirect.html?delay=4000`);
    const instant = await open(`${origin}/test/demo/redirect.html?delay=0`);
    await sleep(6000);
    const targets = (await cdp.send('Target.getTargets')).targetInfos;
    const timedUrl = targets.find((t) => t.targetId === timed)?.url ?? '';
    const instantUrl = targets.find((t) => t.targetId === instant)?.url ?? '';
    check('timed redirect without a click is stopped', timedUrl.includes('/src/warning/warning.html?kind=redirect') && timedUrl.includes('prize-winner.invalid'), timedUrl);
    check('instant hand-off is let through', !instantUrl.includes('/src/warning/warning.html'), instantUrl);

    // 4k2. Misleading link text: own-site links and labels like "cs.CR" are fine; forwarding elsewhere isn't
    const linksTarget = await open(`${origin}/test/demo/links.html`);
    await sleep(2500);
    const linkCheck = await evaluate(cdp, extPage, `(async () => {
      const [t] = await chrome.tabs.query({ url: '*://127.0.0.1/test/demo/links.html' });
      const r = await chrome.runtime.sendMessage({ type: 'getReport', tabId: t.id });
      return r.sections.flatMap((s) => s.checks).find((c) => c.label === 'Misleading link text')?.detail ?? '';
    })()`);
    check('misleading links: forwarding and off-site links flagged, own-site and labels not', /^2 link\(s\)/.test(linkCheck) && /"paypal\.com"/.test(linkCheck) && !/deeplearning|cs\.cr/.test(linkCheck), linkCheck);
    void linksTarget;

    // 4l. "Pause on this site": no pop-up blocking, no forced-redirect stop, grey "off" badge
    await evaluate(cdp, extPage, `chrome.storage.local.set({ pausedSites: ['127.0.0.1'] })`);
    await sleep(300);
    const pausedTarget = await open(`${origin}/test/demo/spam.html?paused`);
    const pausedPage = await attach(pausedTarget);
    await sleep(1200);
    const box = await evaluate(cdp, pausedPage, `(() => { const r = document.querySelector('#plain-text').getBoundingClientRect(); return { x: r.left + 20, y: r.top + r.height / 2 }; })()`);
    for (const type of ['mousePressed', 'mouseReleased']) await cdp.send('Input.dispatchMouseEvent', { type, x: box.x, y: box.y, button: 'left', clickCount: 1 }, pausedPage);
    await sleep(500);
    check('paused site: pop-ups are not blocked', (await evaluate(cdp, pausedPage, 'window.__lastPopup')) === 'opened');
    const pausedState = await evaluate(cdp, extPage, `(async () => {
      const [t] = await chrome.tabs.query({ url: '*://127.0.0.1/test/demo/spam.html?paused' });
      const r = await chrome.runtime.sendMessage({ type: 'getReport', tabId: t.id });
      return { paused: r.paused, badge: await chrome.action.getBadgeText({ tabId: t.id }) };
    })()`);
    check('paused site: report says paused and the badge shows "off"', pausedState?.paused === true && pausedState.badge === 'off', JSON.stringify(pausedState));
    const pausedTimed = await open(`${origin}/test/demo/redirect.html?delay=4000&paused`);
    await sleep(6000);
    const pausedRedirect = (await cdp.send('Target.getTargets')).targetInfos.find((t) => t.targetId === pausedTimed)?.url ?? '';
    check('paused site: a timed redirect is let through', !pausedRedirect.includes('/src/warning/warning.html'), pausedRedirect);
    await evaluate(cdp, extPage, `chrome.storage.local.set({ pausedSites: [] })`);

    for (const page of ['src/welcome/welcome.html', 'src/report/report.html', 'src/options/options.html', 'src/audit/audit.html', 'src/toolkit/toolkit.html', 'src/warning/warning.html?kind=redirect&from=https%3A%2F%2Fnews.example%2F&to=https%3A%2F%2Fprize-winner.invalid%2F']) {
      if (!existsSync(join(ROOT, page))) continue;
      const s = await attach(await open(`chrome-extension://${extId}/${page}`));
      await sleep(600);
      const ok = await evaluate(cdp, s, 'document.body && document.body.innerText.trim().length > 50');
      check(`${page} renders`, ok);
    }
  } finally {
    server.close();
    await stopBrowser(child);
    await removeProfile(profile);
  }

  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} e2e checks passed`);
  return failed ? 1 : 0;
}

main().then((code) => process.exit(code), (e) => { console.error(e); process.exit(1); });
