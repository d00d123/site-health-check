# Threat model

What Site Health Check defends against, what it trusts, and where it stops.

## Who it protects, from whom

**The user** is an ordinary person browsing the web. **The attacker** controls a
website, or a script running on one: a phishing page, a scam ad, a skimmer
injected into a real shop. The attacker can run any JavaScript in their page,
choose its domain name, and host it on any shared platform. They can't modify
the browser or the extension.

Out of scope: malware already on the computer, a compromised browser, network
attackers (HTTPS is the browser's job; the extension only reports when it's
missing), and attacks on other extensions.

## What it defends against

| Threat | Defence | Where |
|---|---|---|
| Lookalike and impersonation domains (`paypa1.com`, Cyrillic `аpple.com`, `paypal.com.secure-login.xyz`) | Full-page block before the site is shown | `src/lib/domain.js`, `src/background.js` |
| Fake login pages for a brand on a domain it doesn't own | In-page warning | `src/content/brand*.js` |
| Card skimmers and credential exfiltration | Watches where form data is sent from inside the page | `src/content/main-world.js`, `formjack*.js` |
| Clipboard hijacking, fake "Sign in with…" pop-ups, hidden autofill fields, tabnabbing | In-page warnings | `src/content/guards.js`, `src/features/tabnab.js` |
| Dangerous downloads (`invoice.pdf.exe`) | Pauses the download and asks | `src/features/downloads.js` |
| Notification spam, pop-unders, forced redirects | Held back until the user acts | `src/content/spam.js`, `src/features/redirects.js` |
| Weak site security (headers, cookies, vulnerable libraries, leaked keys) | Grade in the report | `src/lib/headers.js`, `cookies.js`, `code-checks.js` |

## Trust boundaries

1. **The page is hostile.** Anything it can touch is untrusted:
   - The MAIN-world script (`main-world.js`) runs inside the page's JavaScript,
     so the page can tamper with or imitate it. It only observes and reports via
     `window.postMessage`; the isolated content scripts validate every message,
     and a page that fakes one can only change its own report.
   - Warnings that need a user decision (allowing notifications, pop-ups) only
     count actions backed by a real user gesture (`event.isTrusted`), which a
     page can't forge.
   - In-page warnings are drawn in a **closed** shadow root, so page scripts
     can't read, restyle or click them.
   - The Public Suffix List the MAIN world needs is captured into a private
     variable and removed from the page's global scope before page scripts run.
2. **Content scripts are semi-trusted.** They run in the page's process. The
   background accepts their reports only from the top frame of the tab, checks
   the tab's origin hasn't changed, and validates each field's type and size.
3. **Extension pages are trusted.** Privileged actions (clearing site data,
   trusting a site, reading cookies) are accepted only from the extension's own
   pages (`sender.url` is checked). None of them is web-accessible, so a website
   can't open or frame the warning page.

## Trust decisions the user makes

"Continue anyway" on the block page and **Pause on this site** both save a
**registrable domain**, computed from the full Public Suffix List. A site on a
shared host (`evil.onrender.com`) is its own site, so trusting it never trusts its
neighbours on the same platform. (Before the list was used, it did.)

## Privacy

Nothing leaves the browser unless the user asks: a Toolkit lookup opens the
chosen service in a new tab, and the optional domain-age check sends the domain
to rdap.org. What a user types or copies is never sent. See [PRIVACY.md](PRIVACY.md).

## Known limitations

- **Block timing.** MV3 can't cancel a request from `webRequest`, so the tab is
  redirected to the warning page as soon as the navigation starts. A fast page
  may load briefly first.
- **Top frame only.** Content scripts don't run inside iframes, so a skimmer or
  fake login inside a frame isn't seen by the page-level checks.
- **MAIN-world checks can be evaded.** A determined page can get untouched
  browser functions (for example from a new iframe) and avoid the hooks. These
  checks catch common kits, not targeted attacks.
- **URL checks only see brand imitation.** A phishing page on a neutral address
  can only be caught by the page-level checks. Measured results:
  [eval/RESULTS.md](../eval/RESULTS.md).
- **The brand list is fixed** (`BRANDS` in `src/lib/domain.js`); sites not on it
  get no lookalike protection.
