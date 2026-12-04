// Turns findings from the formjacking detector (src/content/main-world.js →
// src/content/formjack.js) into the `formjacking` check for the Page Code
// section. The data comes from a content script on an untrusted page, so every
// field is re-validated here.
//
// guards: null or { formjack?: {
//   sensitiveFields: number,            // card/password fields on the page
//   fieldKinds: string[],               // kinds of sensitive fields present
//   listeners: [{ scriptHost, events, fieldKinds, scope: 'field'|'form'|'page'|'none', reads }],
//   exfil: [{ destHost, channel, fieldKinds, scriptHost, firstParty, where: 'url'|'body' }],
// } }
// Listeners are third-party only (first-party ones are dropped in the page).
// Validation and severity live in src/content/formjack-core.js, shared with the page.

import '../content/formjack-core.js';

export const { sanitizeFormjack, exfilSeverity } = globalThis.__shcFormjackCore;
const { CARD, HIGH, under, isPayment, isAuth } = globalThis.__shcFormjackCore;
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);

const LISTENER_OK = [ // listen to inputs on purpose: captcha and tag managers
  'googletagmanager.com', 'google-analytics.com', 'google.com', 'gstatic.com', 'recaptcha.net', 'hcaptcha.com',
  'challenges.cloudflare.com',
];

const list = (items) => (items.length <= 1 ? items.join('')
  : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`);
const fieldWords = (kinds) => `the ${list(kinds)} field${kinds.length > 1 ? 's' : ''}`;

export function analyzeFormjack(guards) {
  const f = sanitizeFormjack(obj(guards)?.formjack);
  if (!f) return [];
  const RANK = { critical: 3, fail: 2, contact: 1 };
  const bad = f.exfil.map((e) => ({ e, sev: exfilSeverity(e) })).filter((x) => x.sev)
    .sort((a, b) => RANK[b.sev] - RANK[a.sev]);

  if (bad.length) {
    const { e, sev } = bad[0];
    const others = [...new Set(bad.slice(1).map((x) => x.e.destHost).filter((h) => h !== e.destHost))].slice(0, 3);
    const more = others.length ? ` It also sent typed details to ${list(others)}.` : '';
    const by = e.scriptHost && e.scriptHost !== e.destHost ? ` The code came from ${e.scriptHost}.` : '';
    const what = fieldWords(e.fieldKinds);
    if (sev === 'critical') {
      const card = e.fieldKinds.some((k) => CARD.has(k));
      return [{
        id: 'formjacking', label: card ? 'Card skimmer: card details sent to another site' : 'Password sent to another site',
        status: 'fail', critical: true, penalty: 60,
        detail: `This page sent what you typed in ${what} to ${e.destHost}.${by}${more} This is how card skimmers and password stealers work.`,
        fix: "Don't enter payment or login details on this page. Pay or sign in somewhere you trust, and tell the site.",
      }];
    }
    if (sev === 'fail') {
      return [{
        id: 'formjacking', label: 'Password sent to another site', status: 'fail', penalty: 35,
        detail: `The page's own code sent what you typed in ${what} to ${e.destHost}.${more} Some sites log you in through a service on another domain, but if you don't recognise it, your password may be going to someone else.`,
        fix: "Only sign in if you know the site really uses this service. If you're not sure, don't.",
      }];
    }
    return [{
      id: 'formjacking', label: 'Typed contact details sent to another site', status: 'fail', penalty: 20,
      detail: `This page sent what you typed in ${what} to ${e.destHost}.${by}${more} It went out as you typed, not as part of a form you sent.`,
      fix: 'Expect messages from that company, or leave the field empty.',
    }];
  }

  if (!f.sensitiveFields && !f.fieldKinds.some((k) => HIGH.has(k))) return [];

  const suspects = f.listeners.filter((l) => !isPayment(l.scriptHost) && !isAuth(l.scriptHost) && !under(l.scriptHost, LISTENER_OK))
    .map((l) => ({ ...l, high: l.fieldKinds.filter((k) => HIGH.has(k)) }))
    .filter((l) => l.high.length && (l.reads || l.scope === 'field' || l.scope === 'form'));
  if (suspects.length) {
    const hosts = [...new Set(suspects.map((l) => l.scriptHost))].slice(0, 3);
    const kinds = [...new Set(suspects.flatMap((l) => l.high))];
    const verb = suspects.some((l) => l.reads) ? 'reads' : 'watches';
    return [{
      id: 'formjacking', label: 'Another site\'s script watches card or password fields', status: 'warn', penalty: 15,
      detail: `Code from ${list(hosts)} ${verb} what you type in ${fieldWords(kinds)}. Payment, chat and analytics tools sometimes do this, but so do card skimmers. Nothing was seen being sent to another site.`,
      fix: "If you don't recognise the name, pay or sign in somewhere else.",
    }];
  }

  return [{
    id: 'formjacking', label: 'No card or password skimming seen', status: 'pass',
    detail: 'No other site\'s code was seen reading card or password fields on this page, or sending what you typed to another site.',
  }];
}
