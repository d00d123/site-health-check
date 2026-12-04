// Turns findings from the in-page guards (src/content/guards.js) into checks
// for the Phishing Signals section. The data comes from a content script on an
// untrusted page, so every field is re-validated here.
//
// guards: null (no page scan yet) or { autofill?, clipboard?, bitb?, tabnab? }
//   autofill:  { sensitiveForms, forms, hidden, kinds: string[] }
//   clipboard: { copies, appended, modified, pastejack, addressSwap, last?: { kind, preview, coin? } }
//   bitb:      { candidates, detected, provider?, hasIframe?, hasPassword? }
//   tabnab:    { openerLinks, swapped?: { from, to } }
// A kind is missing when its guard is switched off or hasn't reported yet.

const num = (v) => (Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
const str = (v, max = 80) => (typeof v === 'string' ? v.slice(0, max) : '');
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);

// Only labels the content script can produce, so page-made strings never reach the popup.
const AUTOFILL_KINDS = [
  'email', 'phone', 'name', 'address', 'city', 'postal code', 'country', 'birthday',
  'card number', 'card expiry', 'card security code', 'cardholder name',
];
const CARD_KINDS = new Set(['card number', 'card expiry', 'card security code', 'cardholder name']);
const COINS = new Set(['Bitcoin', 'Ethereum', 'Litecoin', 'Dogecoin', 'Tron', 'Monero', 'Solana']);
const HOST_RE = /^[a-z0-9.-]{1,253}$/i;

const list = (items) => (items.length <= 1 ? items.join('')
  : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`);

function autofillCheck(a) {
  const hidden = num(a.hidden);
  if (!hidden) {
    if (!num(a.sensitiveForms)) return null; // no forms asking for personal details
    return {
      id: 'autofill-hidden', label: 'Hidden autofill fields', status: 'pass',
      detail: 'Forms on this page only ask for details you can see.',
    };
  }
  const kinds = (Array.isArray(a.kinds) ? a.kinds : []).filter((k) => AUTOFILL_KINDS.includes(k)).slice(0, 12);
  const forms = Math.max(1, num(a.forms));
  const card = kinds.some((k) => CARD_KINDS.has(k));
  const what = kinds.length ? `your ${list(kinds)}` : 'personal details';
  return {
    id: 'autofill-hidden', label: 'Hidden fields collect autofill data', status: card ? 'fail' : 'warn', penalty: card ? 30 : 20,
    detail: `${forms === 1 ? 'A form' : `${forms} forms`} on this page ${forms === 1 ? 'has' : 'have'} ${hidden} hidden field(s) for ${what}. `
      + 'If you use autofill, your browser could fill these in without you seeing it.',
    fix: 'Fill in the fields you can see by hand instead of using autofill.',
  };
}

function clipboardCheck(c) {
  const last = obj(c.last);
  const preview = last ? str(last.preview, 80) : '';
  const shown = preview ? ` It put "${preview}" on your clipboard.` : '';
  if (num(c.addressSwap)) {
    const coin = COINS.has(last?.coin) ? `${last.coin} ` : 'crypto ';
    return {
      id: 'clipboard-hijack', label: 'Clipboard hijacking: crypto address swapped', status: 'fail', critical: true, penalty: 50,
      detail: `You copied a ${coin}address, but this page replaced it with a different one.${shown} Sending money to it would go to someone else.`,
      fix: 'Check every character of an address after you paste it.',
    };
  }
  if (num(c.pastejack)) {
    return {
      id: 'clipboard-hijack', label: 'Clipboard hijacking: hidden command', status: 'fail', critical: true, penalty: 40,
      detail: `This page put a command or hidden characters on your clipboard that you didn't select.${shown} Pasting it into a terminal or the Run box could install malware.`,
      fix: "Never paste commands from a page into a terminal or Windows' Run box unless you typed them yourself.",
    };
  }
  if (num(c.modified)) {
    return {
      id: 'clipboard-hijack', label: 'Page changed what you copied', status: 'warn', penalty: 15,
      detail: `You copied some text, but the page put something different on your clipboard (${num(c.modified)} time(s)).`,
    };
  }
  if (num(c.appended)) {
    return {
      id: 'clipboard-hijack', label: 'Page adds text to what you copy', status: 'info',
      detail: 'When you copy text, this page adds extra text such as a link back to the article. Usually harmless.',
    };
  }
  if (num(c.copies)) {
    return {
      id: 'clipboard-hijack', label: 'Clipboard', status: 'pass',
      detail: "This page didn't change what you copied.",
    };
  }
  return null;
}

function bitbCheck(b) {
  if (num(b.detected)) {
    const provider = HOST_RE.test(str(b.provider, 253)) ? b.provider : 'a well-known site';
    return {
      id: 'bitb', label: 'Fake login pop-up (browser-in-the-browser)', status: 'fail', critical: true, penalty: 60,
      detail: `This page draws a window that looks like a ${provider} sign-in pop-up, but it's part of the page. `
        + 'Real pop-ups are separate windows you can drag outside the browser.',
      fix: "Don't sign in here. Open the real site in a new tab instead.",
    };
  }
  if (!num(b.candidates)) return null;
  return {
    id: 'bitb', label: 'Fake login pop-ups', status: 'pass',
    detail: 'No fake browser windows found on this page.',
  };
}

function tabnabCheck(t) {
  const swapped = obj(t.swapped);
  if (swapped && HOST_RE.test(str(swapped.from, 253)) && HOST_RE.test(str(swapped.to, 253))) {
    return {
      id: 'tabnabbing', label: 'Tab changed site while you were away', status: 'fail', penalty: 30,
      detail: `While you were in another tab, this tab switched from ${swapped.from} to ${swapped.to}. `
        + 'Pages you open can do this to show a fake login page.',
      fix: "Don't log in here. Close this tab and open the site yourself.",
    };
  }
  const links = num(t.openerLinks);
  if (links) {
    return {
      id: 'tabnabbing', label: 'Links let new tabs control this page', status: 'warn', penalty: 5,
      detail: `${links} link(s) open a new tab with rel="opener", so the opened page can redirect this one.`,
      fix: 'Remove rel="opener" from target="_blank" links, or use rel="noopener".',
    };
  }
  return null;
}

export function analyzeGuards(guards) {
  const g = obj(guards);
  if (!g) return [];
  const checks = [];
  const add = (fn, data) => {
    const d = obj(data);
    if (!d) return;
    const c = fn(d);
    if (c) checks.push(c);
  };
  add(autofillCheck, g.autofill);
  add(clipboardCheck, g.clipboard);
  add(bitbCheck, g.bitb);
  add(tabnabCheck, g.tabnab);
  return checks;
}
