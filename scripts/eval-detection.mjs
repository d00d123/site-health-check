#!/usr/bin/env node
// Offline detection evaluation for the URL-level checks (src/lib/domain.js).
//
//   node scripts/eval-detection.mjs --phish openphish.txt --legit tranco.txt [--tranco-id ID] [--baseline eval/baseline.json]
//
// --phish  one phishing URL per line (e.g. the OpenPhish community feed, https://openphish.com/feed.txt)
// --legit  one domain per line, most popular first (e.g. the Tranco top sites, https://tranco-list.eu)
// --baseline  an earlier results.json on the same inputs: adds a before/after table
//
// Nothing is fetched or visited: every URL is only parsed and run through the
// same functions the extension uses (analyzeDomain, blockReasons). Page-level
// detections (fake logins, skimmers) need the page itself and aren't measured
// here; scripts/real-world.mjs covers false alarms for those on real sites.
//
// Writes eval/results.json and eval/RESULTS.md. Only aggregate numbers and
// hosting-platform names are written, never the phishing URLs themselves.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { analyzeDomain, blockReasons, registrableDomain, BRANDS } from '../src/lib/domain.js';

const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : null; };
const OUT = new URL('../eval/', import.meta.url);

/** "blocked" (full-page warning), "warned" (a fail or warn in the report) or "clean". */
export function classify(url) {
  if (blockReasons(url).length) return 'blocked';
  return analyzeDomain(url).some((c) => c.status === 'fail' || c.status === 'warn') ? 'warned' : 'clean';
}

const BRAND_NAMES = [...new Set(BRANDS.map((b) => b.name))].filter((n) => n.length >= 4);
/** Does the hostname name a brand the extension protects? That is the class URL checks target. */
export function namesBrand(host) {
  const flat = host.toLowerCase().replace(/[^a-z0-9]/g, '');
  return BRAND_NAMES.some((n) => flat.includes(n));
}

/** "evil.onrender.com" -> "onrender.com": the suffix a site sits under, for shared hosts. */
export function platformOf(host) {
  const reg = registrableDomain(host);
  const i = reg.indexOf('.');
  const suffix = i > 0 ? reg.slice(i + 1) : reg;
  return suffix.includes('.') ? suffix : null; // only multi-label suffixes are hosting platforms or SLDs
}

const pct = (n, d) => (d ? `${((100 * n) / d).toFixed(1)}%` : '—');
const tally = (rows, key) => rows.reduce((m, r) => ((m[r[key]] = (m[r[key]] || 0) + 1), m), {});

export function evaluate(phishUrls, legitDomains) {
  const phish = [];
  for (const url of phishUrls) {
    let host;
    try { host = new URL(url).hostname; } catch { continue; }
    const checks = analyzeDomain(url).filter((c) => c.status === 'fail' || c.status === 'warn').map((c) => c.id);
    phish.push({ verdict: classify(url), brand: namesBrand(host), platform: platformOf(host), checks });
  }
  const legit = legitDomains.map((d) => {
    const url = `https://${d}/`;
    const checks = analyzeDomain(url).filter((c) => c.status === 'fail' || c.status === 'warn').map((c) => c.id);
    return { domain: d, verdict: classify(url), checks };
  });

  const byBrand = (b) => phish.filter((r) => r.brand === b);
  const checkCounts = (rows) => rows.flatMap((r) => r.checks).reduce((m, id) => ((m[id] = (m[id] || 0) + 1), m), {});
  const platforms = Object.entries(tally(phish.filter((r) => r.platform), 'platform'))
    .sort((a, b) => b[1] - a[1]).slice(0, 10);
  return {
    phishing: {
      total: phish.length, verdicts: tally(phish, 'verdict'), checks: checkCounts(phish),
      brandInHost: { total: byBrand(true).length, verdicts: tally(byBrand(true), 'verdict') },
      noBrandInHost: { total: byBrand(false).length, verdicts: tally(byBrand(false), 'verdict') },
      onSharedHosts: phish.filter((r) => r.platform).length,
      topPlatforms: platforms,
    },
    legitimate: {
      total: legit.length, verdicts: tally(legit, 'verdict'), checks: checkCounts(legit),
      // Popular sites the extension would block: each is a false block worth a look.
      falseBlocks: legit.filter((r) => r.verdict === 'blocked').map((r) => r.domain),
    },
  };
}

/** Before/after table against an earlier run on the same inputs. */
export function renderComparison(before, after, label) {
  const hit = (o) => (o.verdicts.blocked || 0) + (o.verdicts.warned || 0);
  const rate = (o) => pct(hit(o), o.total);
  const rows = [
    ['Phishing flagged (blocked + warned)', rate(before.phishing), rate(after.phishing)],
    ['Phishing with a brand in the address, flagged', rate(before.phishing.brandInHost), rate(after.phishing.brandInHost)],
    ['Top sites warned (false alarms)', rate(before.legitimate), rate(after.legitimate)],
    ['Top sites blocked (false blocks)', String(before.legitimate.verdicts.blocked || 0), String(after.legitimate.verdicts.blocked || 0)],
  ];
  return `## Change since ${label}\n\n| Metric | Before | After |\n|---|---|---|\n${rows.map((r) => `| ${r.join(' | ')} |`).join('\n')}\n`;
}

export function renderMarkdown(r, meta) {
  const p = r.phishing, l = r.legitimate, v = (o, k) => o.verdicts[k] || 0;
  const row = (name, o) => `| ${name} | ${o.total} | ${v(o, 'blocked')} (${pct(v(o, 'blocked'), o.total)}) | ${v(o, 'warned')} (${pct(v(o, 'warned'), o.total)}) | ${v(o, 'clean')} (${pct(v(o, 'clean'), o.total)}) |`;
  const checks = (o) => Object.entries(o.checks).sort((a, b) => b[1] - a[1]).map(([id, n]) => `\`${id}\` ${n}`).join(' · ') || 'none';
  return `# Detection evaluation: URL checks

Run ${meta.date} with \`node scripts/eval-detection.mjs\`. Offline: every address is
parsed and run through the extension's own \`analyzeDomain\` and \`blockReasons\`
(src/lib/domain.js); nothing was visited.

| Input | Source | Entries | SHA-256 |
|---|---|---|---|
| Phishing | ${meta.phishSource} | ${p.total} | \`${meta.phishSha.slice(0, 16)}…\` |
| Legitimate | ${meta.legitSource} | ${l.total} | \`${meta.legitSha.slice(0, 16)}…\` |

## Results

| Set | URLs | Blocked | Warned | No warning |
|---|---|---|---|---|
${row('Phishing, all', p)}
${row('Phishing, brand name in the address', p.brandInHost)}
${row('Phishing, no brand in the address', p.noBrandInHost)}
${row('Legitimate (top sites)', l)}

- **Blocked** shows the full-page warning. **Warned** adds a "Be careful" finding to the report.
- On phishing, blocked + warned is the detection rate; on top sites, it is the false-alarm rate.
- Checks that fired on phishing: ${checks(p)}
- Checks that fired on top sites: ${checks(l)}
${l.falseBlocks.length ? `- Top sites that would be blocked: ${l.falseBlocks.map((d) => `\`${d}\``).join(', ')}` : '- No top site would be blocked.'}

${meta.comparison ?? ''}
## Where the phishing was hosted

${p.onSharedHosts} of ${p.total} phishing URLs (${pct(p.onSharedHosts, p.total)}) sat under a multi-label suffix:
a shared hosting platform or a country second-level domain. Most common:

| Suffix | URLs |
|---|---|
${p.topPlatforms.map(([s, n]) => `| \`${s}\` | ${n} |`).join('\n')}

Before the Public Suffix List fix, trusting one site on any of these trusted all of them.

## What this does and doesn't measure

- URL checks can only catch addresses that imitate a brand. Phishing on a neutral
  address (\`account-review-4821.example\`) is out of their reach by design; the
  page-level checks (fake login detection, form and skimmer guards) target those,
  and need the page loaded, so they aren't scored here.
- The phishing set is one day's feed (${p.total} URLs), so treat the percentages as
  a snapshot, not a benchmark.${meta.comparison ? `
- The rules behind the "after" numbers were tuned by looking at this same snapshot,
  so they are optimistic. A later feed the rules haven't seen is the fair test.` : ''}
- The top-sites list includes some ad, tracking and CDN domains; a warning on one of
  those isn't necessarily wrong.
`;
}

function main() {
  const phishFile = arg('--phish'), legitFile = arg('--legit');
  if (!phishFile || !legitFile) {
    console.error('usage: node scripts/eval-detection.mjs --phish urls.txt --legit domains.txt [--tranco-id ID]');
    process.exit(2);
  }
  const read = (f) => readFileSync(f, 'utf8');
  const lines = (t) => t.split('\n').map((s) => s.trim()).filter((s) => s && !s.startsWith('#'));
  const phishText = read(phishFile), legitText = read(legitFile);
  const sha = (t) => createHash('sha256').update(t).digest('hex');
  const trancoId = arg('--tranco-id');
  const meta = {
    date: new Date().toISOString().slice(0, 10),
    phishSource: 'OpenPhish community feed',
    legitSource: `Tranco top ${lines(legitText).length}${trancoId ? ` (list \`${trancoId}\`)` : ''}`,
    phishSha: sha(phishText), legitSha: sha(legitText),
  };
  const results = evaluate(lines(phishText), lines(legitText));
  const baselineFile = arg('--baseline');
  if (baselineFile) {
    const base = JSON.parse(read(baselineFile));
    if (base.meta.phishSha !== meta.phishSha || base.meta.legitSha !== meta.legitSha) {
      console.error('baseline was run on different inputs; a comparison would be meaningless'); process.exit(2);
    }
    meta.comparison = renderComparison(base.results, results, `the ${base.meta.date} baseline (\`${baselineFile}\`)`);
  }
  mkdirSync(OUT, { recursive: true });
  writeFileSync(new URL('results.json', OUT), `${JSON.stringify({ meta, results }, null, 2)}\n`);
  writeFileSync(new URL('RESULTS.md', OUT), renderMarkdown(results, meta));
  const p = results.phishing, l = results.legitimate;
  const hit = (o) => (o.verdicts.blocked || 0) + (o.verdicts.warned || 0);
  console.log(`phishing: ${hit(p)}/${p.total} flagged (${pct(hit(p), p.total)}), blocked ${p.verdicts.blocked || 0}`);
  console.log(`top sites: ${hit(l)}/${l.total} flagged (${pct(hit(l), l.total)}), blocked ${l.verdicts.blocked || 0}`);
  console.log('wrote eval/results.json and eval/RESULTS.md');
}

import { fileURLToPath } from 'node:url';
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
