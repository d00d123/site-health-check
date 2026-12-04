import { verdictFor, VERDICTS } from './verdict.js';

// Per-site history: remembers a compact snapshot of each visit's report and
// reports what got worse (or better) since the previous visit.

export const SESSION_GAP_MS = 30 * 60 * 1000; // reloads within 30 min count as one visit
export const MAX_VISITS = 30;


const RANK = { pass: 0, info: 0, warn: 1, fail: 2 };
const VERDICT_RANK = { safe: 0, caution: 1, danger: 2 };

/** Compact, comparable form of a report. */
export function snapshot(report) {
  const sections = {};
  for (const s of report.sections) {
    const checks = {};
    for (const c of s.checks) if (c.status !== 'unknown') checks[c.id] = { status: c.status, label: c.label };
    // Only compare sections that were fully measured both times, so a visit
    // where the page hadn't finished loading doesn't look like a regression.
    sections[s.id] = { complete: s.checks.every((c) => c.status !== 'unknown'), checks };
  }
  return { score: report.score, grade: report.grade, verdict: report.verdict?.key ?? null, sections, trackers: report.trackers ?? null };
}

export function diffSnapshots(prev, cur) {
  const changes = [];
  for (const [sid, cs] of Object.entries(cur.sections)) {
    const ps = prev.sections?.[sid];
    if (!ps?.complete || !cs.complete) continue;
    for (const [id, c] of Object.entries(cs.checks)) {
      const was = ps.checks[id]?.status ?? 'pass'; // a check that only appears when failing
      if (RANK[c.status] > RANK[was]) changes.push({ kind: 'worse', label: c.label, from: was, to: c.status });
    }
    for (const [id, p] of Object.entries(ps.checks)) {
      const now = cs.checks[id]?.status ?? 'pass';
      if (RANK[p.status] > RANK[now]) changes.push({ kind: 'better', label: cs.checks[id]?.label ?? p.label, from: p.status, to: now });
    }
  }
  if (Array.isArray(prev.trackers) && Array.isArray(cur.trackers)) {
    for (const name of cur.trackers) if (!prev.trackers.includes(name)) changes.push({ kind: 'new-tracker', label: name });
  }
  // Only a change of verdict (e.g. Safe → Be careful) is worth an alert, not A → B.
  const verdictOf = (snap) => VERDICTS[snap.verdict] ?? verdictFor(snap.score); // older snapshots only have the score
  const was = verdictOf(prev);
  const now = verdictOf(cur);
  if (was.key !== now.key && was.key !== 'unknown' && now.key !== 'unknown') {
    changes.unshift({ kind: VERDICT_RANK[now.key] > VERDICT_RANK[was.key] ? 'grade-down' : 'grade-up', from: was.label, to: now.label });
  }
  return changes;
}

/** Returns a new history entry with this report recorded. */
export function recordVisit(entry, report, loadId, now = Date.now()) {
  const snap = { ...snapshot(report), t: now, loadId };
  const e = entry ? structuredClone(entry) : { firstSeen: now, visits: [], last: null, prev: null };
  const visit = { t: now, score: snap.score, grade: snap.grade };

  const sameVisit = e.last && (e.last.loadId === loadId || now - e.last.t < SESSION_GAP_MS);
  if (sameVisit) {
    e.last = snap;
    if (e.visits.length) e.visits[e.visits.length - 1] = visit; else e.visits.push(visit);
  } else {
    e.prev = e.last;
    e.last = snap;
    e.visits.push(visit);
  }
  e.visits = e.visits.slice(-MAX_VISITS);
  return e;
}

export function historySummary(entry) {
  if (!entry?.last) return null;
  return {
    firstSeen: entry.firstSeen,
    visits: entry.visits,
    previousVisit: entry.prev?.t ?? null,
    changes: entry.prev ? diffSnapshots(entry.prev, entry.last) : [],
  };
}

export const isRegression = (summary) => !!summary?.changes.some((c) => c.kind === 'grade-down'); // only a verdict change; smaller changes are listed in the popup
