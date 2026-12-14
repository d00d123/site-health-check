# Site Health Check

[![CI](https://github.com/d00d123/site-health-check/actions/workflows/ci.yml/badge.svg)](https://github.com/d00d123/site-health-check/actions/workflows/ci.yml)

A browser extension that checks every site you visit for scams, attacks and weak security, and warns you before you get hurt. Everything runs locally in your browser.

![Site Health Check blocking an impersonation site, flagging a fake PayPal login, catching a card skimmer and a fake sign-in window](docs/demo.gif)

<sub>Recorded from the real extension in headless Chrome against the demo pages in <code>test/demo/</code>.</sub>

## Security features

**Site verdict**
- Safety verdict on the toolbar badge: ✓ Safe, ! Be careful, ✕ Dangerous
- Security setup grade (A–F) for headers, cookies and outdated code
- Tracking level (None to High) for ad, analytics and session-recording trackers
- Alerts when a site you've visited before gets less safe

**Phishing protection**
- Detects lookalike domains (`paypa1.com`, `аpple.com` in Cyrillic, `paypal.com.secure-login.xyz`)
- Detects fake login pages that copy a brand on a domain it doesn't own
- Blocks impersonation sites with a full-page warning
- Warns before you type a password on an unsafe page
- Shows where links really go and flags misleading ones

**In-page attack detection**
- Card skimmers that send what you type to another site
- Fake "Sign in with…" pop-up windows drawn inside the page
- Clipboard hijacking (swapped crypto addresses, hidden commands)
- Hidden form fields that steal autofill data
- Tabs that secretly switch to another site (tabnabbing)

**Blocking**
- Pauses dangerous downloads such as `invoice.pdf.exe`
- Holds back notification spam
- Blocks pop-under ads
- Stops pages from redirecting you without a click
- Removes tracking codes (`utm_`, `fbclid`, `gclid`) from links

**Site checks**
- HTTPS, HSTS, Content-Security-Policy and clickjacking protection
- Cookie flags (`Secure`, `HttpOnly`, `SameSite`)
- JavaScript libraries with known vulnerabilities
- API keys leaked in page code
- Known trackers and session recorders

**Tools**
- Security Toolkit: look up any link, domain, IP, file hash or email on VirusTotal, Google Safe Browsing, urlscan.io, SSL Labs, WHOIS and more
- Unwraps Safe Links, Proofpoint and redirect links to show the real destination
- Checks files by fingerprint (SHA-256) without uploading them
- Right-click any link to check it before opening
- Extension auditor that ranks your other extensions by risk
- Clears a site's cookies and stored data in one click
- Pause on any site in one click (download checks stay on)

## How well it works

Measured, not claimed. Full numbers and method: [eval/RESULTS.md](eval/RESULTS.md).

| Test | Set | Result |
|---|---|---|
| False alarms, full extension | 130 popular sites, including login pages (`scripts/real-world.mjs`) | **0** warnings, banners or blocks |
| False alarms, URL checks | Tranco top 10,000 | 0.7% warned, **0** blocked |
| Phishing caught by URL checks alone | 300 live OpenPhish URLs | 16.3% warned |
| ...where the address names a brand | 42 of those 300 | **88%** warned |

**Measure, fix, re-measure.** The first run found 4 popular sites that would be
wrongly blocked and two patterns that slipped through. The fixes, each aimed at a
cause the data showed:

| Fix | Why |
|---|---|
| Typos only block when a finger could have slipped (a dropped, doubled or neighbouring key) | `twister` isn't a typo of `twitter`; it's a different word |
| Brand names fused into longer words warn on free hosts and high-abuse endings | `coinbasesking.vip` was missed, but `googletagmanager.com` is Google's own |
| A brand's name on a country ending warns unless the brand runs regional sites | `roblox.com.pt` is a copy; `amazon.co.jp` is real |
| Brand top-level domains (`.google`, `.microsoft`) and verified first-party domains count as official | Only Google can register under `.google` |

| Metric | Before | After |
|---|---|---|
| Phishing flagged | 10.0% | 16.3% |
| Phishing with a brand in the address, flagged | 50.0% | 88.1% |
| Top sites warned | 0.9% | 0.7% |
| Top sites blocked | 4 | 0 |

The rules were tuned on this snapshot, so the "after" numbers are optimistic until
checked against a later feed. URL checks only reach phishing that names a brand:
86% of the URLs didn't, which is what the page-level checks (fake logins,
skimmers) are for. Details: [eval/RESULTS.md](eval/RESULTS.md).

## Performance

Registrable domains use the full Public Suffix List (145 KB), loaded into every
page twice: once for the content scripts, once for the page's own world. Measured
with `npm run bench` (V8, M1 Pro): under 1 ms to load, under 1 ms for the first
lookup, about 2–4 µs per lookup after that. A compact encoding would save about 21%
of the size, or roughly 0.2 ms per page: not worth the extra code.

## Security design

What it trusts, what it doesn't, and its known limits: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Privacy

- No account, no server, no tracking
- Only contacts outside services when you click a lookup or turn on the optional domain-age check
- Never sends what you type or copy

Full details and permission reasons: [docs/PRIVACY.md](docs/PRIVACY.md)

## Install

Download the latest Chrome or Firefox zip from [Releases](https://github.com/d00d123/site-health-check/releases/latest), or build from source:

1. Download or clone this repository.
2. Open `chrome://extensions` (or `brave://extensions`) and turn on **Developer mode**.
3. Click **Load unpacked** and select the repository folder.
4. Pin the extension from the puzzle-piece menu.

Works in Chrome, Brave, Edge and other Chromium browsers (version 111+).

**Firefox (128+):** run `npm run build:firefox`, open `about:debugging#/runtime/this-firefox`,
click **Load Temporary Add-on** and pick `dist/firefox/manifest.json`.

## Development

No dependencies; Node 22+.

| Command | What it does |
|---|---|
| `npm test` | Unit tests (`node --test`) |
| `npm run check` | Unit tests plus a syntax check of every script |
| `npm run e2e` | Loads the real extension in headless Chrome and checks it against the demo pages in `test/demo/` |
| `npm run build` / `npm run zip` | Builds `dist/chrome` and `dist/firefox` (and store-ready zips) |
| `npm run psl` | Regenerates the Public Suffix List data from publicsuffix.org (run it now and then; CI checks both copies match) |
| `npm run bench` | Measures the per-page cost of the Public Suffix List data |
| `node scripts/real-world.mjs` | Visits 130 popular sites and lists every warning raised (false-alarm check) |
| `node scripts/eval-detection.mjs` | Offline evaluation of the URL checks against a phishing feed and a top-sites list (`--baseline` adds a before/after table) |

CI runs the unit tests, the e2e test and both builds on every push and pull request.

## License

MIT. See [LICENSE](LICENSE).
