// Plain-language presentation of a report: one Safety verdict a user can act on
// (Safe / Be careful / Dangerous), plus two secondary facets about the site
// itself (Security setup grade, Tracking level) and a one-line summary.
// The numeric scores stay internal; these are what people see.

export const VERDICTS = {
  safe: { key: 'safe', label: 'Safe', icon: '✓', badge: '✓', color: '#16a34a', description: 'No warning signs.' },
  caution: { key: 'caution', label: 'Be careful', icon: '!', badge: '!', color: '#d97706', description: 'Something deserves a second look.' },
  danger: { key: 'danger', label: 'Dangerous', icon: '✕', badge: '✕', color: '#dc2626', description: 'Signs of a scam or attack.' },
  unknown: { key: 'unknown', label: 'Not checked yet', icon: '?', badge: '', color: '#6b7280', description: 'Reload the page to check it.' },
};

// Critical findings cap the Safety score at 45, so they always land on "danger".
export function verdictFor(score) {
  if (score == null || !Number.isFinite(score)) return VERDICTS.unknown;
  if (score < 60) return VERDICTS.danger;
  if (score < 80) return VERDICTS.caution;
  return VERDICTS.safe;
}

/**
 * The verdict for a whole report: the score sets the baseline, and any failed
 * Safety check (e.g. misleading link text) means at least "Be careful", so the
 * verdict never says Safe while the report lists a failed safety check.
 */
export function verdictForReport(report) {
  const base = verdictFor(report?.score);
  if (base.key !== 'safe') return base;
  const safetyFail = (report?.sections ?? []).some((s) => s.group === 'safety' && s.checks.some((c) => c.status === 'fail'));
  return safetyFail ? VERDICTS.caution : base;
}

/** Tracking level from the Trackers section score. */
export function trackingLevelFor(score, trackerCount = 0) {
  if (score == null || !Number.isFinite(score)) return { key: 'unknown', label: 'Unknown' };
  if (score >= 100 && !trackerCount) return { key: 'none', label: 'None' };
  if (score >= 85) return { key: 'low', label: 'Low' };
  if (score >= 65) return { key: 'medium', label: 'Medium' };
  return { key: 'high', label: 'High' };
}

const WEAK_SETUP = new Set(['C', 'D', 'F']);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const sentence = (s) => (s.endsWith('.') ? s : `${s}.`);

/**
 * One line that ties the verdict and the facets together, e.g.
 * "Safe to use. The site's own security setup is weak and it uses 5 trackers."
 */
export function summaryFor(report) {
  const verdict = report?.verdict ?? verdictFor(report?.score);
  const topSafety = (report?.topIssues ?? []).find((i) => i.group === 'safety' && (i.status === 'fail' || i.status === 'warn'));

  if (verdict.key === 'unknown') return 'Not enough information yet. Reload the page to check it.';
  if (verdict.key === 'danger') return `${sentence(report.critical?.[0] ?? topSafety?.label ?? 'Serious warning signs on this page')} Don't sign in, pay or download anything here.`;
  if (verdict.key === 'caution') {
    // No safety issue to name usually means plain HTTP capped the verdict.
    const capped = (report.sections ?? []).some((s) => s.checks.some((c) => c.safetyCap != null && c.status === 'fail'));
    return `${sentence(topSafety?.label ?? (capped ? 'This page is not encrypted' : 'Some warning signs on this page'))} Check the address before you sign in or pay.`;
  }

  const extras = [];
  if (WEAK_SETUP.has(report.setup?.grade)) extras.push("the site's own security setup is weak");
  const trackers = report.trackers?.length ?? 0;
  if (report.tracking?.key === 'high') extras.push(trackers ? `it uses ${plural(trackers, 'tracker')}` : 'it tracks you heavily');
  else if (report.tracking?.key === 'medium') extras.push(trackers ? `it uses ${plural(trackers, 'tracker')}` : 'it uses some tracking');
  if (!extras.length) return 'Safe to use. No warning signs found.';
  const joined = extras.length === 2 ? `${extras[0]} and ${extras[1]}` : extras[0];
  return `Safe to use, but ${joined}.`;
}
