// Combines every analyzer into one report with per-section and overall grades.
import { analyzeHeaders } from './headers.js';
import { analyzeCookies } from './cookies.js';
import { analyzeDomain } from './domain.js';
import { analyzeTrackers, listTrackers } from './trackers.js';
import { analyzeForms, analyzeLinks, analyzeMixedContent } from './page-checks.js';
import { analyzeLibraries, analyzeSecrets, analyzeSri } from './code-checks.js';
import { analyzeGuards } from './guard-checks.js';
import { analyzeFormjack } from './formjack-checks.js';
import { analyzeBrandSignals } from './brand-checks.js';
import { verdictForReport, trackingLevelFor, summaryFor } from './verdict.js';

// What people see (src/lib/verdict.js):
//  - Safety ("is this site safe for *me* right now?"): phishing signals and links,
//    shown as a verdict (Safe / Be careful / Dangerous) and on the badge, because
//    it's what a visitor can act on.
//  - Security setup ("has the owner protected visitors well?"): headers, page code
//    and cookies, as a letter grade. A weak setup doesn't mean the site is dangerous.
//  - Tracking ("how much does it track me?"): known trackers and session recorders, as a level.
// Weights are relative within each group.
const SECTIONS = [
  { id: 'phishing', title: 'Phishing Signals', group: 'safety', weight: 0.65 },
  { id: 'links', title: 'Links', group: 'safety', weight: 0.35 },
  { id: 'transport', title: 'Connection & Headers', group: 'setup', weight: 0.55 },
  { id: 'code', title: 'Page Code', group: 'setup', weight: 0.25 },
  { id: 'cookies', title: 'Cookies', group: 'setup', weight: 0.20 },
  { id: 'privacy', title: 'Trackers', group: 'tracking', weight: 1 },
];

export const GROUPS = {
  safety: { title: 'Safety', description: 'Is this site safe for you to use right now?' },
  setup: { title: 'Security setup', description: "How well the site's owner protects visitors. A weak setup doesn't mean the site is dangerous." },
  tracking: { title: 'Tracking', description: 'How much the site follows what you do with ad, analytics and session-recording trackers.' },
};

const DEFAULT_PENALTY = { fail: 25, warn: 10 };
// A critical failure (e.g. homoglyph domain, password over HTTP) caps the
// Safety score, so a site can't "average out" a phishing red flag. A check can
// also set its own `safetyCap` (e.g. no HTTPS caps Safety at C) from any section.
const CRITICAL_CAP = 45;
const STATUS_WEIGHT = { fail: 3, warn: 2, unknown: 0, info: 0, pass: 0 };

export function penaltyOf(check) {
  if (check.status !== 'fail' && check.status !== 'warn') return 0;
  return check.penalty ?? DEFAULT_PENALTY[check.status];
}

export function gradeFor(score) {
  if (score == null) return '?';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

const STATUS_ORDER = { fail: 0, warn: 1, unknown: 2, info: 3, pass: 4 };
const sortChecks = (checks) => [...checks].sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);

function scoreSection(checks) {
  const measurable = checks.filter((c) => c.status !== 'unknown');
  if (measurable.length === 0) return null;
  return Math.max(0, 100 - checks.reduce((sum, c) => sum + penaltyOf(c), 0));
}

/**
 * @param {object} input
 * @param {string} input.url
 * @param {object|null} input.headers        lower-cased header map
 * @param {string} [input.headersSource]     'live' | 'refetch'
 * @param {Array|null} input.cookies         chrome.cookies.Cookie[]
 * @param {object|null} input.page           content-script scan result
 * @param {object|null} input.thirdParty     { domain: count }
 * @param {Array|null} [input.libs]          [{ name, version }] detected JS libraries
 * @param {object|null} [input.guards]       { kind: data } from in-page guards
 * @param {object} [input.extraChecks]       { sectionId: Check[] } from feature modules
 */
export function buildReport(input) {
  const { url } = input;
  const byId = {
    transport: [...analyzeHeaders(input.headers, url), ...analyzeMixedContent(input.page, url)],
    phishing: [...analyzeDomain(url), ...analyzeForms(input.page, url), ...analyzeGuards(input.guards ?? null), ...analyzeBrandSignals(input.guards ?? null, url)],
    privacy: analyzeTrackers(input.thirdParty),
    links: analyzeLinks(input.page),
    code: [...analyzeFormjack(input.guards ?? null), ...analyzeSecrets(input.page), ...analyzeLibraries(input.libs ?? null), ...analyzeSri(input.page)],
    cookies: analyzeCookies(input.cookies, url),
  };
  // Checks contributed by feature modules (e.g. domain age): { sectionId: Check[] }
  for (const [sid, checks] of Object.entries(input.extraChecks ?? {})) {
    if (byId[sid] && Array.isArray(checks)) byId[sid].push(...checks);
  }

  const sections = SECTIONS.map((s) => {
    const checks = sortChecks(byId[s.id]);
    const score = scoreSection(checks);
    return { ...s, checks, score, grade: gradeFor(score) };
  });

  const groupScore = (group) => {
    const scored = sections.filter((s) => s.group === group && s.score != null);
    const totalWeight = scored.reduce((w, s) => w + s.weight, 0);
    return totalWeight ? Math.round(scored.reduce((sum, s) => sum + s.score * s.weight, 0) / totalWeight) : null;
  };

  const all = sections.flatMap((s) => s.checks.map((c) => ({ ...c, section: s.id, group: s.group })));
  const failing = all.filter((c) => c.status === 'fail' || c.status === 'warn');
  const critical = all.filter((c) => c.critical && c.status === 'fail');

  let score = groupScore('safety');
  if (score != null) {
    if (critical.length) score = Math.min(score, CRITICAL_CAP);
    for (const c of failing) if (c.safetyCap != null) score = Math.min(score, c.safetyCap);
  }
  const setupScore = groupScore('setup');
  const trackingScore = groupScore('tracking');

  // The three things most worth knowing: critical first, then Safety issues, then by penalty.
  const rank = (c) => (c.critical && c.status === 'fail' ? 1000 : 0) + (c.group === 'safety' ? 100 : 0)
    + STATUS_WEIGHT[c.status] * 10 + penaltyOf(c) / 10;
  const topIssues = failing.sort((a, b) => rank(b) - rank(a)).slice(0, 3)
    .map(({ id, label, detail, status, section, group, critical: isCritical }) => ({ id, label, detail, status, section, group, critical: !!isCritical }));

  const notes = [];
  if (input.headersSource === 'refetch') notes.push('This tab was opened before the extension started, so headers were fetched again without cookies.');
  if (!input.page || !input.thirdParty) notes.push('Some checks need a fresh page load. Click "Rescan".');

  const report = {
    url,
    host: new URL(url).hostname,
    // `score`/`grade` are the Safety grade (the badge); kept as top-level fields for compatibility.
    score,
    grade: gradeFor(score),
    safety: { score, grade: gradeFor(score) },
    setup: { score: setupScore, grade: gradeFor(setupScore) },
    tracking: { score: trackingScore, ...trackingLevelFor(trackingScore, listTrackers(input.thirdParty)?.length ?? 0) },
    topIssues,
    critical: critical.map((c) => c.label),
    sections,
    trackers: listTrackers(input.thirdParty),
    counts: {
      fail: all.filter((c) => c.status === 'fail').length,
      warn: all.filter((c) => c.status === 'warn').length,
      pass: all.filter((c) => c.status === 'pass').length,
    },
    notes,
    generatedAt: new Date().toISOString(),
  };
  report.verdict = verdictForReport(report);
  report.summary = summaryFor(report);
  return report;
}

const MD_ICON = { pass: '✅', warn: '⚠️', fail: '❌', info: 'ℹ️', unknown: '❔' };

export function toMarkdown(report) {
  const lines = [
    `# Site Health Check: ${report.host}`,
    '',
    `**${report.verdict?.label ?? report.grade}**: ${report.summary ?? ''}`,
    '',
    `Security setup: **${report.setup?.grade ?? '?'}** · Tracking: **${report.tracking?.label ?? 'Unknown'}** · ${report.counts.fail} failed · ${report.counts.warn} warnings · ${report.counts.pass} passed`,
    '',
    `URL: ${report.url}  `,
    `Scanned: ${new Date(report.generatedAt).toLocaleString()}`,
  ];
  if (report.critical.length) lines.push('', `> **Critical:** ${report.critical.join('; ')}`);
  for (const s of report.sections) {
    lines.push('', `## ${s.title} — ${s.grade}${s.score != null ? ` (${s.score})` : ''}`, '');
    for (const c of s.checks) {
      lines.push(`- ${MD_ICON[c.status]} **${c.label}**: ${c.detail}`);
      if (c.fix && c.status !== 'pass') lines.push(`  - Fix: \`${c.fix}\``);
    }
  }
  return lines.join('\n') + '\n';
}
