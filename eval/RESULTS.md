# Detection evaluation: URL checks

Run 2026-12-14 with `node scripts/eval-detection.mjs`. Offline: every address is
parsed and run through the extension's own `analyzeDomain` and `blockReasons`
(src/lib/domain.js); nothing was visited.

| Input | Source | Entries | SHA-256 |
|---|---|---|---|
| Phishing | OpenPhish community feed | 300 | `7a0ae18ca0fadf9d…` |
| Legitimate | Tranco top 10000 (list `8PNXV`) | 10000 | `c07a029dc3a91f4e…` |

## Results

| Set | URLs | Blocked | Warned | No warning |
|---|---|---|---|---|
| Phishing, all | 300 | 0 (0.0%) | 49 (16.3%) | 251 (83.7%) |
| Phishing, brand name in the address | 42 | 0 (0.0%) | 37 (88.1%) | 5 (11.9%) |
| Phishing, no brand in the address | 258 | 0 (0.0%) | 12 (4.7%) | 246 (95.3%) |
| Legitimate (top sites) | 10000 | 0 (0.0%) | 73 (0.7%) | 9927 (99.3%) |

- **Blocked** shows the full-page warning. **Warned** adds a "Be careful" finding to the report.
- On phishing, blocked + warned is the detection rate; on top sites, it is the false-alarm rate.
- Checks that fired on phishing: `lookalike` 37 · `tld` 13
- Checks that fired on top sites: `tld` 36 · `lookalike` 27 · `punycode` 10
- No top site would be blocked.

## Change since the 2026-12-14 baseline (`eval/baseline-2026-12-14.json`)

| Metric | Before | After |
|---|---|---|
| Phishing flagged (blocked + warned) | 10.0% | 16.3% |
| Phishing with a brand in the address, flagged | 50.0% | 88.1% |
| Top sites warned (false alarms) | 0.9% | 0.7% |
| Top sites blocked (false blocks) | 4 | 0 |

## Where the phishing was hosted

211 of 300 phishing URLs (70.3%) sat under a multi-label suffix:
a shared hosting platform or a country second-level domain. Most common:

| Suffix | URLs |
|---|---|
| `pages.dev` | 144 |
| `vercel.app` | 20 |
| `blogspot.com` | 14 |
| `workers.dev` | 5 |
| `netlify.app` | 5 |
| `github.io` | 5 |
| `com.pt` | 4 |
| `gitbook.io` | 4 |
| `com.et` | 2 |
| `com.ss` | 1 |

Before the Public Suffix List fix, trusting one site on any of these trusted all of them.

## What this does and doesn't measure

- URL checks can only catch addresses that imitate a brand. Phishing on a neutral
  address (`account-review-4821.example`) is out of their reach by design; the
  page-level checks (fake login detection, form and skimmer guards) target those,
  and need the page loaded, so they aren't scored here.
- The phishing set is one day's feed (300 URLs), so treat the percentages as
  a snapshot, not a benchmark.
- The rules behind the "after" numbers were tuned by looking at this same snapshot,
  so they are optimistic. A later feed the rules haven't seen is the fair test.
- The top-sites list includes some ad, tracking and CDN domains; a warning on one of
  those isn't necessarily wrong.
