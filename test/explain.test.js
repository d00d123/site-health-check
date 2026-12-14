import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { explain, hasExplanation, EXPLANATIONS, GENERIC_EXPLANATION } from '../src/lib/explain.js';
import { buildDemoReport } from '../src/popup/demo-report.js';

const LIB = fileURLToPath(new URL('../src/lib/', import.meta.url));
// Modules whose `id:` keys are not check ids.
const NOT_ANALYZERS = new Set(['scoring.js', 'settings.js', 'history.js', 'explain.js', 'lookups.js']); // lookups.js: service catalog, not checks
// Ids emitted by in-page guards and feature modules that may live outside src/lib.
const EXTRA_IDS = ['autofill-hidden', 'clipboard-hijack', 'bitb', 'tabnabbing', 'domain-age'];

/** Every check id the analyzers in src/lib can emit, found by reading their source. */
function collectCheckIds() {
  const ids = new Set(EXTRA_IDS);
  for (const file of readdirSync(LIB).filter((f) => f.endsWith('.js') && !NOT_ANALYZERS.has(f))) {
    const src = readFileSync(LIB + file, 'utf8');
    for (const m of src.matchAll(/\bid:\s*(['"])([\w-]+)\1/g)) ids.add(m[2]);
    // Dynamic ids such as `link-${rule.code}`: expand with every `code: '…'` in the same file.
    for (const m of src.matchAll(/\bid:\s*`([\w-]*)\$\{[^}]+\}`/g)) {
      const codes = [...src.matchAll(/\bcode:\s*(['"])([\w-]+)\1/g)].map((c) => c[2]);
      assert.ok(codes.length, `${file}: could not expand dynamic id \`${m[1]}\${…}\``);
      for (const code of codes) ids.add(m[1] + code);
    }
  }
  return [...ids].sort();
}

test('every check id the analyzers can emit has a plain-English explanation', () => {
  const ids = collectCheckIds();
  assert.ok(ids.length > 40, `expected many check ids, found ${ids.length}`);
  for (const id of ['https', 'csp', 'link-mismatch', 'link-data', 'cookie-secure', 'lookalike']) {
    assert.ok(ids.includes(id), `id collector missed ${id}`);
  }
  const missing = ids.filter((id) => !hasExplanation(id));
  assert.deepEqual(missing, [], `missing explanations: ${missing.join(', ')}`);
});

test('explanations are short, non-empty sentences', () => {
  for (const [id, { why, whatToDo }] of Object.entries(EXPLANATIONS)) {
    for (const [field, text] of [['why', why], ['whatToDo', whatToDo]]) {
      assert.equal(typeof text, 'string', `${id}.${field}`);
      assert.ok(text.length >= 10 && text.length <= 180, `${id}.${field} should be short (${text.length} chars)`);
      assert.match(text, /[.!?]$/, `${id}.${field} should end with punctuation`);
      assert.ok((text.match(/[.!?](\s|$)/g) || []).length <= 2, `${id}.${field} should be 1–2 sentences`);
    }
  }
});

test('unknown ids fall back gracefully', () => {
  assert.equal(explain('link-something-new'), GENERIC_EXPLANATION);
  assert.equal(explain('totally-unknown'), GENERIC_EXPLANATION);
  assert.equal(explain(undefined), GENERIC_EXPLANATION);
  assert.equal(explain('__proto__'), GENERIC_EXPLANATION);
  assert.equal(hasExplanation('toString'), false);
});

test('every check in the demo report is explained', () => {
  const r = buildDemoReport();
  for (const c of r.sections.flatMap((s) => s.checks)) assert.ok(hasExplanation(c.id), c.id);
});
