# Site Health Check

[![CI](https://github.com/d00d123/site-health-check/actions/workflows/ci.yml/badge.svg)](https://github.com/d00d123/site-health-check/actions/workflows/ci.yml)

A browser extension that checks every site you visit for scams, attacks and weak security, and warns you before you get hurt. Everything runs locally in your browser.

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
| False alarms, URL checks | Tranco top 10,000 | 0.9% warned, 4 would be blocked (0.04%) |
| Phishing caught by URL checks alone | 300 live OpenPhish URLs | 10% warned, none blocked |
| ...where the address names a brand | 42 of those 300 | 50% warned |

The URL checks are the cheap first layer: they only catch addresses that imitate
a brand, and most of today's phishing doesn't: 86% of the URLs named no brand
in the address, and 70% sat on shared hosts like `pages.dev` and `vercel.app`
or under country second-level domains. Known misses worth fixing next:
brand names fused into longer words (`coinbasesking`), and copies of a brand's
domain under other country endings (`roblox.com.pt`). Page-level checks (fake
logins, skimmers) aren't scored offline. Snapshot from 2026-12-14.

## Security design

What it trusts, what it doesn't, and its known limits: [THREAT_MODEL.md](THREAT_MODEL.md).

## Privacy

- No account, no server, no tracking
- Only contacts outside services when you click a lookup or turn on the optional domain-age check
- Never sends what you type or copy

Full details and permission reasons: [PRIVACY.md](PRIVACY.md)

## Install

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
| `npm run psl` | Regenerates the Public Suffix List data (a workflow does this quarterly) |
| `node scripts/real-world.mjs` | Visits 130 popular sites and lists every warning raised (false-alarm check) |
| `node scripts/eval-detection.mjs` | Offline evaluation of the URL checks against a phishing feed and a top-sites list |

CI runs the unit tests, the e2e test and both builds on every push and pull request.

## License

MIT. See [LICENSE](LICENSE).
