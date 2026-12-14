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
| Phishing, all | 300 | 0 (0.0%) | 30 (10.0%) | 270 (90.0%) |
| Phishing, brand name in the address | 42 | 0 (0.0%) | 21 (50.0%) | 21 (50.0%) |
| Phishing, no brand in the address | 258 | 0 (0.0%) | 9 (3.5%) | 249 (96.5%) |
| Legitimate (top sites) | 10000 | 4 (0.0%) | 87 (0.9%) | 9909 (99.1%) |

- **Blocked** shows the full-page warning. **Warned** adds a "Be careful" finding to the report.
- On phishing, blocked + warned is the detection rate; on top sites, it is the false-alarm rate.
- Checks that fired on phishing: `lookalike` 21 · `tld` 9
- Checks that fired on top sites: `lookalike` 54 · `tld` 27 · `punycode` 10
- Top sites that would be blocked: `googll.store`, `s-microsoft.com`, `wal-mart.com`, `twister.porn`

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
- The top-sites list includes some ad, tracking and CDN domains; a warning on one of
  those isn't necessarily wrong.
