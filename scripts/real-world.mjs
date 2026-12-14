// Real-world false-alarm check: loads the extension in headless Chrome, visits
// a list of popular, legitimate sites, and records every warning it raises.
// On these sites any "Be careful" / "Dangerous" verdict, in-page banner or
// block page is a false alarm (or a real finding worth a look).
//
//   node scripts/real-world.mjs [--out results.json] [--only host1,host2]
//
// Needs Chrome and an internet connection. Sites that block headless browsers
// or time out are listed as "not checked", not as passes.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const BROWSER = [process.env.CHROME_PATH, '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome', '/usr/bin/chromium'].filter(Boolean).find((p) => existsSync(p));
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : null; };

// Popular sites across categories, including sign-in and payment pages
// (the pages most likely to trip phishing and skimmer checks).
export const SITES = [
  // search, portals, mail
  'https://www.google.com/', 'https://accounts.google.com/', 'https://www.bing.com/', 'https://duckduckgo.com/',
  'https://www.yahoo.com/', 'https://login.yahoo.com/', 'https://outlook.live.com/', 'https://login.microsoftonline.com/',
  'https://proton.me/', 'https://www.icloud.com/',
  // social and video
  'https://www.youtube.com/', 'https://www.facebook.com/', 'https://www.instagram.com/', 'https://x.com/',
  'https://www.linkedin.com/login', 'https://www.reddit.com/', 'https://www.pinterest.com/', 'https://www.tiktok.com/',
  'https://www.twitch.tv/', 'https://discord.com/login', 'https://web.whatsapp.com/', 'https://telegram.org/',
  'https://www.quora.com/', 'https://medium.com/', 'https://www.tumblr.com/',
  // shopping
  'https://www.amazon.com/', 'https://www.ebay.com/', 'https://www.walmart.com/', 'https://www.target.com/',
  'https://www.bestbuy.com/', 'https://www.etsy.com/', 'https://www.costco.com/', 'https://www.homedepot.com/',
  'https://www.ikea.com/', 'https://www.nike.com/', 'https://www.temu.com/', 'https://www.aliexpress.com/',
  'https://www.wayfair.com/', 'https://www.chewy.com/', 'https://www.shopify.com/',
  // money
  'https://www.paypal.com/signin', 'https://www.chase.com/', 'https://www.bankofamerica.com/', 'https://www.wellsfargo.com/',
  'https://www.capitalone.com/', 'https://www.citi.com/', 'https://www.americanexpress.com/', 'https://www.discover.com/',
  'https://www.fidelity.com/', 'https://investor.vanguard.com/', 'https://robinhood.com/', 'https://www.coinbase.com/',
  'https://www.binance.com/', 'https://venmo.com/', 'https://cash.app/', 'https://stripe.com/', 'https://www.intuit.com/',
  'https://www.paypay.ne.jp/',
  // tech and work
  'https://www.apple.com/', 'https://appleid.apple.com/', 'https://www.microsoft.com/', 'https://github.com/login',
  'https://gitlab.com/users/sign_in', 'https://stackoverflow.com/', 'https://www.npmjs.com/', 'https://www.python.org/',
  'https://www.docker.com/', 'https://www.cloudflare.com/', 'https://aws.amazon.com/', 'https://vercel.com/',
  'https://www.netlify.com/', 'https://slack.com/', 'https://zoom.us/', 'https://www.notion.so/', 'https://www.figma.com/',
  'https://www.canva.com/', 'https://www.adobe.com/', 'https://www.dropbox.com/login', 'https://www.salesforce.com/',
  'https://www.atlassian.com/', 'https://mail.proton.me/', 'https://www.mozilla.org/', 'https://wordpress.com/',
  'https://pages.github.com/',
  // news and reference
  'https://www.wikipedia.org/', 'https://en.wikipedia.org/wiki/Phishing', 'https://www.nytimes.com/', 'https://www.cnn.com/',
  'https://www.bbc.com/', 'https://www.theguardian.com/', 'https://www.washingtonpost.com/', 'https://www.foxnews.com/',
  'https://www.cnbc.com/', 'https://www.forbes.com/', 'https://www.npr.org/', 'https://www.reuters.com/',
  'https://www.espn.com/', 'https://weather.com/', 'https://www.imdb.com/', 'https://www.khanacademy.org/',
  'https://www.coursera.org/', 'https://www.duolingo.com/', 'https://telegra.ph/',
  // travel, food, services
  'https://www.booking.com/', 'https://www.airbnb.com/', 'https://www.expedia.com/', 'https://www.uber.com/',
  'https://www.doordash.com/', 'https://www.yelp.com/', 'https://www.tripadvisor.com/', 'https://www.zillow.com/',
  'https://www.indeed.com/', 'https://www.craigslist.org/', 'https://www.starbucks.com/', 'https://www.mcdonalds.com/',
  // entertainment and games
  'https://www.netflix.com/login', 'https://www.spotify.com/', 'https://www.hulu.com/', 'https://www.disneyplus.com/',
  'https://www.roblox.com/', 'https://store.steampowered.com/', 'https://store.epicgames.com/',
  // government and shipping
  'https://www.irs.gov/', 'https://www.usps.com/', 'https://www.ups.com/', 'https://www.fedex.com/', 'https://www.dhl.com/',
  'https://www.nasa.gov/', 'https://www.cdc.gov/', 'https://www.who.int/',
];

function connect(child) {
  let nextId = 1, buf = '';
  const pending = new Map();
  child.stdio[4].on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let i;
    while ((i = buf.indexOf('\0')) !== -1) {
      const msg = JSON.parse(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (msg.id && pending.has(msg.id)) {
        const { ok, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        msg.error ? reject(new Error(msg.error.message)) : ok(msg.result);
      }
    }
  });
  return (method, params = {}, sessionId) => new Promise((ok, reject) => {
    const id = nextId++;
    pending.set(id, { ok, reject });
    child.stdio[3].write(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`);
  });
}
const withTimeout = (p, ms) => Promise.race([p, sleep(ms).then(() => { throw new Error('timeout'); })]);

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

async function main() {
  if (!BROWSER) { console.log('No Chrome found; set CHROME_PATH.'); return; }
  const only = arg('--only')?.split(',');
  const sites = only ? SITES.filter((u) => only.some((h) => u.includes(h))) : SITES;
  const profile = mkdtempSync(join(tmpdir(), 'shc-real-'));
  const child = spawn(BROWSER, ['--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
    `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--disable-search-engine-choice-screen',
    `--user-agent=${UA}`, '--window-size=1280,900', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'], detached: process.platform !== 'win32' });
  stopBrowserOnInterrupt(child, profile);
  const send = connect(child);
  const evaluate = async (sessionId, expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  };
  const results = [];
  try {
    const { id: extId } = await send('Extensions.loadUnpacked', { path: ROOT });
    await sleep(800);
    const { targetId: extTarget } = await send('Target.createTarget', { url: `chrome-extension://${extId}/src/options/options.html` });
    const { sessionId: ext } = await send('Target.attachToTarget', { targetId: extTarget, flatten: true });
    await sleep(800);

    async function visit(url) {
      const row = { url };
      let targetId;
      try {
        ({ targetId } = await send('Target.createTarget', { url }));
        const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
        await sleep(9000); // load + idle scan + guard scans
        const info = (await send('Target.getTargets')).targetInfos.find((t) => t.targetId === targetId);
        row.finalUrl = info?.url ?? '';
        row.blockPage = row.finalUrl.startsWith(`chrome-extension://${extId}/src/warning/`);
        // In-page banners live in a closed shadow root; read every text node, piercing shadow roots.
        if (!row.blockPage) {
          const { root } = await withTimeout(send('DOM.getDocument', { depth: -1, pierce: true }, sessionId), 15000);
          const texts = [];
          (function walk(n) { if (n.nodeType === 3) texts.push(n.nodeValue); for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) walk(c); })(root);
          row.banners = texts.map((t, i) => (t === 'Site Health Check' ? texts[i + 1] : null)).filter(Boolean);
        }
        const report = await withTimeout(evaluate(ext, `(async () => {
          const t = (await chrome.tabs.query({})).find((x) => x.url === ${JSON.stringify(row.finalUrl)});
          if (!t) return null;
          const r = await chrome.runtime.sendMessage({ type: 'getReport', tabId: t.id });
          if (!r || r.error) return { error: r?.error ?? 'no report' };
          const safety = (r.sections ?? []).filter((s) => s.group === 'safety').flatMap((s) => s.checks)
            .filter((c) => c.status === 'fail' || c.status === 'warn').map((c) => ({ id: c.id, status: c.status, label: c.label, detail: c.detail }));
          return { verdict: r.verdict?.key, summary: r.summary, setup: r.setup?.grade, tracking: r.tracking?.key, critical: r.critical, safety,
            badge: await chrome.action.getBadgeText({ tabId: t.id }) };
        })()`), 20000);
        Object.assign(row, report ?? { error: 'tab not found' });
      } catch (e) {
        row.error = String(e.message || e);
      } finally {
        if (targetId) send('Target.closeTarget', { targetId }).catch(() => {});
      }
      const alarm = row.blockPage || (row.banners?.length) || row.verdict === 'caution' || row.verdict === 'danger';
      console.log(`${row.error ? '  ?' : alarm ? '  ✖' : '  ✔'} ${url}  ${row.error ?? `${row.verdict}${row.blockPage ? ' BLOCKED' : ''}${row.banners?.length ? ` banners: ${row.banners.join(' / ')}` : ''}${row.safety?.length ? `  [${row.safety.map((c) => `${c.status}:${c.label}`).join('; ')}]` : ''}`}`);
      results.push(row);
    }

    const queue = [...sites];
    await Promise.all(Array.from({ length: 5 }, async () => { while (queue.length) await visit(queue.shift()); }));
  } finally {
    await stopBrowser(child);
    await removeProfile(profile);
  }

  const checked = results.filter((r) => r.blockPage || (!r.error && r.verdict && r.verdict !== 'unknown'));
  const alarms = checked.filter((r) => r.blockPage || r.banners?.length || r.verdict === 'caution' || r.verdict === 'danger');
  console.log(`\nChecked ${checked.length} of ${results.length} sites · false alarms: ${alarms.length}` +
    ` (${checked.length ? ((alarms.length / checked.length) * 100).toFixed(1) : 0}%)` +
    ` · blocked: ${checked.filter((r) => r.blockPage).length} · banners: ${checked.filter((r) => r.banners?.length).length}` +
    ` · Be careful: ${checked.filter((r) => r.verdict === 'caution').length} · Dangerous: ${checked.filter((r) => r.verdict === 'danger').length}`);
  const out = arg('--out');
  // Saved results keep each final address without its query or fragment: sign-in
  // pages redirect to URLs full of one-time state, nonce and request-id values.
  const bare = (u) => { try { const x = new URL(u); return `${x.origin}${x.pathname}`; } catch { return u; } };
  if (out) writeFileSync(out, JSON.stringify(results.map((r) => ({ ...r, finalUrl: bare(r.finalUrl) })), null, 1));
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
