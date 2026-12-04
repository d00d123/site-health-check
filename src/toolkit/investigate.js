// "Investigate example.com: VirusTotal ↗ · Safe Browsing ↗ · SSL Labs ↗ · WHOIS ↗ · More tools →"
// Shared by the popup, the link-check page and the download warning. Plain links,
// so it needs no extension APIs. Only the domain/IP is ever put in these links.
import { quickLookups, detectInput } from '../lib/lookups.js';

const SHORT_NAMES = { safebrowsing: 'Safe Browsing', icann: 'WHOIS' };

/**
 * @param {HTMLElement} container
 * @param {string} value          host, domain, IP or URL (reduced to its domain)
 * @param {string} toolkitHref    relative path to toolkit.html from the calling page
 * @returns {boolean} whether anything was rendered
 */
export function renderInvestigate(container, value, toolkitHref = '../toolkit/toolkit.html') {
  container.replaceChildren();
  const detected = detectInput(String(value ?? '').replace(/^\[|\]$/g, '')); // URL hostnames wrap IPv6 in []
  const subject = detected.domain ?? (detected.type === 'ip' ? detected.value : null);
  if (!subject) { container.hidden = true; return false; }

  const label = document.createElement('span');
  label.className = 'inv-label';
  label.textContent = `Investigate ${subject}:`;
  container.append(label);

  const link = (text, href, title) => {
    const a = document.createElement('a');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.textContent = text;
    if (title) a.title = title;
    return a;
  };
  for (const l of quickLookups(subject)) {
    container.append(link(`${SHORT_NAMES[l.id] ?? l.name} ↗`, l.url, `${l.description} Shares ${l.shares} with ${l.sharesWith}.`));
  }
  const more = link('More tools →', `${toolkitHref}?q=${encodeURIComponent(subject)}`, 'Open the Security Toolkit');
  more.className = 'inv-more';
  container.append(more);
  container.hidden = false;
  return true;
}
