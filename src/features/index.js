// Optional feature modules. Each exports `register(ctx)`, called synchronously
// when the service worker starts (so event listeners are registered at top level).
// See `ctx` in src/background.js for the API available to features.
export * as welcome from './welcome.js';
export * as downloads from './downloads.js';
export * as contextMenu from './context-menu.js';
export * as notifications from './notifications.js';
export * as domainAge from './domain-age.js';
export * as tabnab from './tabnab.js';
export * as extAudit from './ext-audit.js';
export * as clearSite from './clear-site.js';
export * as trackingParams from './tracking-params.js';
export * as redirects from './redirects.js';
