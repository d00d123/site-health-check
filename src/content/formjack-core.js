// Card-skimmer (formjacking) core, shared by the in-page check (src/content/formjack.js)
// and the report (src/lib/formjack-checks.js): what counts as valid data, which
// sites may receive what you type, and how bad a leak is. A plain script, not a
// module: content scripts load it from manifest.json (before formjack.js), and
// formjack-checks.js imports it for its side effect. Either way it sets
// globalThis.__shcFormjackCore. Pure functions, no browser APIs.
(() => {
  if (globalThis.__shcFormjackCore) return;
  const num = (v, max = 10000) => (Number.isFinite(v) && v > 0 ? Math.min(Math.floor(v), max) : 0);
  const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);
  const HOST_RE = /^(?=.*[a-z0-9])[a-z0-9.-]{1,253}$/;
  const host = (v) => (typeof v === 'string' && HOST_RE.test(v.toLowerCase()) ? v.toLowerCase() : '');

  const FIELD_KINDS = ['card number', 'card security code', 'card expiry', 'password', 'email', 'phone'];
  const CARD = new Set(['card number', 'card security code', 'card expiry']);
  const HIGH = new Set([...CARD, 'password']);
  const CHANNELS = new Set(['fetch', 'xhr', 'beacon', 'websocket', 'image', 'script']);
  const BEACONS = new Set(['beacon', 'websocket', 'image', 'script']);
  const EVENTS = new Set(['keydown', 'keyup', 'keypress', 'input', 'change', 'blur', 'focusout', 'paste']);
  const SCOPES = new Set(['field', 'form', 'page', 'none']);

  // Expected recipients, by what they may legitimately receive.
  const PAYMENT_DOMAINS = [
    'stripe.com', 'stripe.network', 'braintreegateway.com', 'braintree-api.com', 'braintreepayments.com',
    'paypal.com', 'paypalobjects.com', 'adyen.com', 'adyenpayments.com', 'checkout.com', 'squareup.com',
    'squarecdn.com', 'square.com', 'authorize.net', 'worldpay.com', 'klarna.com', 'mollie.com', 'razorpay.com',
    'cybersource.com', 'globalpay.com', 'payu.com', 'mercadopago.com',
  ];
  const AUTH_DOMAINS = [
    'auth0.com', 'okta.com', 'oktapreview.com', 'onelogin.com', 'microsoftonline.com', 'live.com',
    'identitytoolkit.googleapis.com', 'securetoken.googleapis.com', 'amazoncognito.com', 'supabase.co',
    'clerk.accounts.dev', 'stytch.com', 'fusionauth.io', 'workos.com', 'descope.com', 'frontegg.com', 'kinde.com',
  ];
  const CONTACT_DOMAINS = [ // newsletter, CRM and analytics tools that normally receive an email or phone
    'list-manage.com', 'mailchimp.com', 'klaviyo.com', 'hubspot.com', 'hsforms.com', 'hsforms.net', 'hubapi.com',
    'segment.io', 'segment.com', 'google-analytics.com', 'googletagmanager.com', 'facebook.com', 'facebook.net',
    'convertkit.com', 'mailerlite.com', 'sendinblue.com', 'brevo.com', 'intercom.io', 'zendesk.com', 'typeform.com',
    'formspree.io', 'salesforce.com', 'pardot.com', 'marketo.com', 'mktoresp.com', 'attentivemobile.com', 'omnisend.com',
  ];
  const under = (h, list) => list.some((d) => h === d || h.endsWith(`.${d}`));
  const isPayment = (h) => under(h, PAYMENT_DOMAINS);
  const isAuth = (h) => under(h, AUTH_DOMAINS) || /^cognito-idp\.[a-z0-9-]+\.amazonaws\.com$/.test(h);

  /** Is sending these kinds to this host expected (payment provider, login service…)? */
  function expectedRecipient(destHost, kinds) {
    const h = host(destHost);
    if (!h) return false;
    return kinds.every((k) => (CARD.has(k) ? isPayment(h)
      : k === 'password' ? isPayment(h) || isAuth(h)
        : isPayment(h) || isAuth(h) || under(h, CONTACT_DOMAINS)));
  }

  const kindsOf = (v) => [...new Set((Array.isArray(v) ? v : []).filter((k) => FIELD_KINDS.includes(k)))];

  /** Validated copy of the formjack guard data, or null. */
  function sanitizeFormjack(raw) {
    const f = obj(raw);
    if (!f) return null;
    const listeners = (Array.isArray(f.listeners) ? f.listeners : []).slice(0, 10).map(obj).filter(Boolean)
      .map((l) => ({
        scriptHost: host(l.scriptHost),
        events: [...new Set((Array.isArray(l.events) ? l.events : []).filter((e) => EVENTS.has(e)))],
        fieldKinds: kindsOf(l.fieldKinds),
        scope: SCOPES.has(l.scope) ? l.scope : 'none',
        reads: l.reads === true,
      }))
      .filter((l) => l.scriptHost && l.fieldKinds.length);
    const exfil = (Array.isArray(f.exfil) ? f.exfil : []).slice(0, 10).map(obj).filter(Boolean)
      .map((e) => ({
        destHost: host(e.destHost),
        channel: CHANNELS.has(e.channel) ? e.channel : '',
        fieldKinds: kindsOf(e.fieldKinds),
        scriptHost: host(e.scriptHost),
        firstParty: e.firstParty === true,
        where: e.where === 'url' ? 'url' : 'body',
      }))
      .filter((e) => e.destHost && e.channel && e.fieldKinds.length);
    return { sensitiveFields: num(f.sensitiveFields, 500), fieldKinds: kindsOf(f.fieldKinds), listeners, exfil };
  }

  /**
   * How bad one exfiltration is: 'critical' | 'fail' | 'contact' | null (expected).
   * Card data to anyone but a payment provider is critical. A password is
   * critical unless the page's own code POSTed it with fetch/XHR (which is how
   * many sites log in through an API on another domain): then it's a plain fail.
   */
  function exfilSeverity(e) {
    if (expectedRecipient(e.destHost, e.fieldKinds)) return null;
    if (e.fieldKinds.some((k) => CARD.has(k))) return 'critical';
    if (e.fieldKinds.includes('password')) {
      return BEACONS.has(e.channel) || e.where === 'url' || !e.firstParty ? 'critical' : 'fail';
    }
    return 'contact';
  }

  globalThis.__shcFormjackCore = Object.freeze({ CARD, HIGH, under, isPayment, isAuth, sanitizeFormjack, exfilSeverity });
})();
