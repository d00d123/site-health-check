# Site Health Check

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

## License

MIT. See [LICENSE](LICENSE).
