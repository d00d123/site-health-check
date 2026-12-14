# Privacy Policy

Last updated: December 4, 2026

Site Health Check checks the sites you visit for scams, attacks and weak security. All checks run inside your browser.

## What it collects

Nothing. Site Health Check has no account, no server, no analytics and no ads. The developer receives no data from it.

## What it stores on your device

It keeps the following in your browser's extension storage. None of it leaves your device:

- **Settings:** which checks are turned on.
- **Your lists:** sites you chose to trust, and sites where you paused the extension.
- **Site history:** for each site you visit, a summary of its last 30 checks: grade, verdict and tracker count. No page content, and nothing you typed. You can delete it with **Clear site history** in Options.
- **Extension auditor:** the ID, version and risk level of your other extensions, so it can tell you when one changes.
- **Short-term data:** per-tab results and download warnings. The browser deletes these when it closes.

Removing the extension deletes all of this.

## When it contacts other sites

Site Health Check sends network requests only in these cases:

| When | What is sent | To |
|---|---|---|
| You click a lookup in the Security Toolkit | The link, domain, IP, file hash or email you entered | The service you picked (e.g. VirusTotal, urlscan.io), opened in a new tab |
| You click **Reveal destination** on a short link | A request for that short link | The link shortener (e.g. bit.ly), without your cookies |
| You turn on **Check how old a domain is** (off by default) | The domain name of the site you visit | rdap.org and the domain's registry |
| You open the popup on a tab that was open before the extension was installed | A repeat request for the page, to read its security headers | The site you are already on, without your cookies |

It never sends what you type into pages, your passwords, your clipboard, your files or your browsing history.

## Third parties

Lookup services you choose to open in the Toolkit have their own privacy policies. Site Health Check does not share data with anyone else, sell it or use it for advertising.

## Changes

Any change to this policy will be published in this file, with a new date above.

## Contact

Open an issue on this project's GitHub page.

---

## Permission justifications

**Single purpose:** warn you about scams, attacks and weak security on the sites you visit.

| Permission | Why it is needed |
|---|---|
| Access to all sites (`<all_urls>`) | Checks every page you open for phishing, card skimmers, fake logins and clipboard hijacking, and reads each site's security headers. |
| `webRequest` | Reads response headers (HTTPS, HSTS, CSP, cookies) to grade a site's security, and spots redirects that happen without a click. It observes only and blocks nothing. |
| `declarativeNetRequest` | Removes tracking codes (`utm_`, `fbclid`, `gclid`) from links, and switches that off on sites you pause. |
| `tabs` | Matches each result to the right tab, updates the toolbar badge, and shows the full-page warning in place of an impersonation site. |
| `storage` | Saves your settings, trusted and paused sites, and site history on your device. |
| `cookies` | Checks cookie security flags (`Secure`, `HttpOnly`, `SameSite`) and clears a site's cookies when you click **Clear site data**. |
| `downloads` | Pauses risky downloads such as `invoice.pdf.exe` until you choose to keep or delete them. |
| `notifications` | Alerts you when a site you've visited before gets less safe, or when an extension changes. |
| `contextMenus` | Adds **Check this link** to the right-click menu. |
| `browsingData` (optional) | Asked for only when you turn it on. Clears a site's stored data (cache, databases, offline files) when you click **Clear site data**. |
| `management` (optional) | Asked for only when you open the extension auditor. Lists your other extensions so they can be ranked by risk, and lets you turn off or remove one. |

**Remote code:** none. All code ships inside the extension.
